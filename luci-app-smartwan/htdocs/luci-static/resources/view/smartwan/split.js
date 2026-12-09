'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';


/*
 * 提交 smartwan 配置。
 *
 * 不用 uci.apply()：它内部调 callApply(timeout, true)（rollback=true），
 * rpcd 在 savedir 状态不一致时会返回 ubus code 6 (PERMISSION_DENIED)。
 * 也不用 uci.commit()：LuCI 的 uci.js 没有暴露这个方法。
 * 改用 rpc.declare 直接调 ubus uci.commit，只写 /etc/config/smartwan，
 * 不触发 rollback 快照机制；后续由 callReconfigure() 让守护进程重新下发。
 */
var callCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

function safeApply() {
	return uci.changes().then(function(changes) {
		var dirty = changes && changes.smartwan && changes.smartwan.length;

		if (!dirty)
			return true;

		return callCommit('smartwan').then(function() {
			/* commit 只写了服务端 /etc/config/smartwan，
			 * 客户端 uci.js 的内存状态还留着旧 changes → 右上角一直显示「N 个未保存」。
			 * unload + load 让客户端重新从服务端拉取已提交的干净状态。 */
			uci.unload('smartwan');
			return uci.load('smartwan');
		}).then(function() {
			/* LuCI 的 ui.changes 单例通过 'uci-applied' 事件清零指示器。
			 * 正常流程里 uci.apply() → confirm 成功后会 dispatch 此事件；
			 * 我们绕过了 apply/confirm，必须手动触发。 */
			document.dispatchEvent(new CustomEvent('uci-applied'));
		});
	});
}


/*
 * smartwan 分流模板页（docs/design-v2.md 第 2.4 / 2.5 / 3.4 / 6 节）
 *
 * 这个页面做两件事：
 *   1) 维护 config geo 'geo' 里的国内分流参数（cn_direct / cn_target / cn_fallback_target）；
 *   2) 一键把两条内置策略写进 uci：
 *        priority 50  match_geo=cn      target=<cn_target>
 *        priority 60  match_geo=not_cn  target=<cn_fallback_target>
 *      段名固定为 auto_cn / auto_not_cn，重复点击只会覆盖，不会重复添加。
 *   3) 维护运营商优先：balance.mode=operator + balance.operator_priority（list）。
 *
 * 规则摘要完全由 uci 推导（不解析 nft），只用于让用户确认「将要生成什么」；
 * 真正的 nft 文本以守护进程下发的为准。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var CN_POLICY = 'auto_cn';
var NOT_CN_POLICY = 'auto_not_cn';
var CN_PRIORITY = '50';
var NOT_CN_PRIORITY = '60';

var OPERATORS = [
	[ 'telecom', _('电信') ],
	[ 'unicom', _('联通') ],
	[ 'mobile', _('移动') ],
	[ 'cernet', _('教育网') ]
];

/* ------------------------------------------------------------------ */
/* 小工具                                                              */
/* ------------------------------------------------------------------ */

function loadCSS() {
	if (document.getElementById('smartwan-css'))
		return;

	var href = 'luci-static/resources/view/smartwan/smartwan.css';

	try {
		if (typeof(L.url) == 'function')
			href = L.url('luci-static/resources/view/smartwan/smartwan.css');
	}
	catch (e) { }

	document.head.appendChild(E('link', {
		'id': 'smartwan-css',
		'rel': 'stylesheet',
		'type': 'text/css',
		'href': href
	}));
}

function errText(err) {
	if (err == null)
		return '';

	if (typeof(err) === 'string')
		return err;

	if (err.message != null)
		return String(err.message);

	try {
		return JSON.stringify(err);
	}
	catch (e) {
		return String(err);
	}
}

function safe(promise, fallback) {
	return Promise.resolve(promise).then(function(res) {
		return (res != null) ? res : fallback;
	}).catch(function() {
		return fallback;
	});
}

function toArray(v) {
	if (v == null || v === '')
		return [];

	return Array.isArray(v) ? v : [ v ];
}

function replaceChildren(node, children) {
	if (!node)
		return;

	while (node.firstChild)
		node.removeChild(node.firstChild);

	for (var i = 0; i < children.length; i++)
		if (children[i] != null)
			node.appendChild(children[i]);
}

function truthy(v, dflt) {
	if (v == null || v === '')
		return !!dflt;

	return !(v === '0' || v === 0 || v === false || v === 'false' || v === 'off' || v === 'disabled');
}

function geoVal(key, dflt) {
	var v = uci.get('smartwan', 'geo', key);

	if (v == null || v === '')
		return dflt;

	return String(v);
}

function balanceVal(key, dflt) {
	var v = uci.get('smartwan', 'balance', key);

	if (v == null || v === '')
		return dflt;

	return String(v);
}

function operatorLabel(id) {
	for (var i = 0; i < OPERATORS.length; i++)
		if (OPERATORS[i][0] === id)
			return OPERATORS[i][1];

	return id;
}

function targetLabel(target) {
	switch (target) {
	case 'main':
		return _('主路由表（直连，不打 mark）');

	case 'balance':
		return _('负载均衡（多线调度）');

	case 'proxy':
		return _('代理插件（交给它接手）');
	}

	return _('线路') + ' ' + target;
}

/* 把带 match_geo 的策略整理出来，供摘要显示 */
function geoPolicies() {
	var out = [];

	uci.sections('smartwan', 'policy', function(section, name) {
		var geo = section.match_geo;

		if (geo == null || geo === '')
			return;

		out.push({
			name: name,
			priority: parseInt(section.priority, 10) || 100,
			geo: String(geo),
			target: section.target || 'balance',
			enabled: section.enabled !== '0'
		});
	});

	out.sort(function(a, b) {
		return a.priority - b.priority;
	});

	return out;
}

/* ------------------------------------------------------------------ */
/* 页面                                                                */
/* ------------------------------------------------------------------ */

return view.extend({
	load: function() {
		loadCSS();

		return uci.load('smartwan').then(function() {
			if (uci.get('smartwan', 'geo') == null)
				uci.add('smartwan', 'geo', 'geo');

			if (uci.get('smartwan', 'balance') == null)
				uci.add('smartwan', 'balance', 'balance');
		});
	},

	render: function() {
		var self = this;

		this.previewNode = E('pre', { 'class': 'sw-log' }, []);
		this.formNode = E('div', {}, []);
		this.statusNode = E('div', {}, []);

		this.writeBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'click': function(ev) {
				return self.handleWritePolicies(ev);
			}
		}, [ _('一键写入分流策略') ]);

		this.removeBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-reset',
			'click': function(ev) {
				return self.handleRemovePolicies(ev);
			}
		}, [ _('删除内置分流策略') ]);

		this.refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				self.updatePreview();
			}
		}, [ _('刷新摘要') ]);

		this.updatePreview();

		var page = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('分流模板') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('国内直连 + 非国内走备选：两条内置策略的优先级固定为 50 和 60，排在普通策略（默认 100）之前，因此只要用户策略优先级更小仍可以覆盖它们。')
				]),
				this.statusNode,
				E('div', { 'class': 'sw-actions' }, [
					this.writeBtn,
					this.removeBtn,
					this.refreshBtn
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('规则摘要（按当前 uci 推导）') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('下面只是从 uci 推导出的摘要，便于确认目标与顺序；实际 nft 文本由守护进程生成，可到「工具 → 诊断」查看。')
				]),
				this.previewNode
			]),
			this.formNode
		]);

		return Promise.resolve(this.renderSettings()).then(function(formNode) {
			replaceChildren(self.formNode, [ formNode ]);
			return page;
		});
	},

	/* -------------------------------------------------------------- */
	/* uci 表单                                                        */
	/* -------------------------------------------------------------- */

	renderSettings: function() {
		var m, s, o, i;

		m = new form.Map('smartwan', _('分流参数'),
			_('修改后点击「保存并应用」重新下发；需要把两条内置策略写进配置时，用页面顶部的「一键写入分流策略」。'));

		/* ---- 国内 / 非国内分流 ---- */

		s = m.section(form.TypedSection, 'geo', _('国内分流'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'cn_direct', _('启用国内直连分流'),
			_('开启后，smartwan 按 GEO 集合生成「国内直连 + 非国内走备选」两条规则。关闭则只保留普通策略。'));
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.ListValue, 'cn_target', _('国内流量目标'),
			_('main 表示走主路由表（不打 mark，真正的直连）；balance 表示参与多线调度。'));
		o.value('main', _('主路由表（直连）'));
		o.value('balance', _('负载均衡（多线调度）'));
		o.value('proxy', _('代理插件（不干预）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			o.value(name, _('线路') + ' ' + (section.label || name) + ' (' + name + ')');
		});

		o.default = 'main';
		o.depends('cn_direct', '1');

		o = s.option(form.ListValue, 'cn_fallback_target', _('非国内流量目标'),
			_('接代理插件时建议选「代理插件（不干预）」；只用多线不做分流时选负载均衡。'));
		o.value('main', _('主路由表（直连）'));
		o.value('balance', _('负载均衡（多线调度）'));
		o.value('proxy', _('代理插件（不干预）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			o.value(name, _('线路') + ' ' + (section.label || name) + ' (' + name + ')');
		});

		o.default = 'balance';
		o.depends('cn_direct', '1');

		/* ---- 运营商优先 ---- */

		s = m.section(form.TypedSection, 'balance', _('运营商线路优先'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.ListValue, 'mode', _('调度模式'),
			_('operator 模式下，目的地址属于某运营商时优先走该运营商的线路；都不命中时回落到 weighted 权重调度。') +
			' ' +
			_('注意：当「策略路由」页的「代理兼容设置」把 settings.mode 设为 failover（只做故障切换）时，operator 模式不生效。'));
		o.value('weighted', _('weighted（按权重随机）'));
		o.value('failover', _('failover（只用最优线路）'));
		o.value('hash', _('hash（按五元组粘滞）'));
		o.value('operator', _('operator（运营商优先）'));
		o.default = 'weighted';
		o.rmempty = false;

		o = s.option(form.MultiValue, 'operator_priority', _('参与的运营商'),
			_('只对勾选的运营商做优先匹配；留空表示全部运营商都参与。线路自身属于哪个运营商由「线路」页的识别结果或手动指定决定。'));
		for (i = 0; i < OPERATORS.length; i++)
			o.value(OPERATORS[i][0], OPERATORS[i][1]);
		o.depends('mode', 'operator');

		this.map = m;

		return m.render();
	},

	/* -------------------------------------------------------------- */
	/* 规则摘要                                                        */
	/* -------------------------------------------------------------- */

	updatePreview: function() {
		var cnDirect = truthy(uci.get('smartwan', 'geo', 'cn_direct'), false);
		var cnTarget = geoVal('cn_target', 'main');
		var fbTarget = geoVal('cn_fallback_target', 'balance');
		var mode = balanceVal('mode', 'weighted');
		var ops = toArray(uci.get('smartwan', 'balance', 'operator_priority'));
		var lines = [];
		var i;

		var cnExists = (uci.get('smartwan', CN_POLICY) != null);
		var fbExists = (uci.get('smartwan', NOT_CN_POLICY) != null);

		lines.push(_('【内置分流规则】'));
		lines.push('  ' + _('国内直连开关 cn_direct') + ' = ' + (cnDirect ? _('开启') : _('关闭')));

		if (cnDirect) {
			lines.push('  ' + 'priority ' + CN_PRIORITY + '  ip daddr @cn_v4 / @cn_v6  ->  ' + targetLabel(cnTarget) +
				'   [' + _('目标 cn_target') + ' = ' + cnTarget + ']');
			lines.push('  ' + 'priority ' + NOT_CN_PRIORITY + '  ip daddr != @cn_v4 / @cn_v6  ->  ' + targetLabel(fbTarget) +
				'   [' + _('目标 cn_fallback_target') + ' = ' + fbTarget + ']');
		}
		else {
			lines.push('  ' + _('（未开启，不会生成上面两条规则）'));
		}

		lines.push('');
		lines.push(_('【运营商优先】'));
		lines.push('  ' + _('调度模式 balance.mode') + ' = ' + mode);

		if (mode === 'operator') {
			var names = [];

			for (i = 0; i < ops.length; i++)
				names.push(operatorLabel(String(ops[i])));

			lines.push('  ' + _('参与运营商') + ' = ' + (names.length ? names.join('、') : _('全部')));
			lines.push('  ' + _('目标地址属于某运营商 → 优先该运营商的线路；零命中回落 weighted 权重调度'));
		}
		else {
			lines.push('  ' + _('（当前不是 operator 模式，不会做运营商优先）'));
		}

		lines.push('');
		lines.push(_('【配置中的 GEO 策略】'));

		var policies = geoPolicies();

		if (!policies.length) {
			lines.push('  ' + _('（没有 match_geo 策略）'));
		}
		else {
			for (i = 0; i < policies.length; i++)
				lines.push('  priority ' + String(policies[i].priority) + '  ' +
					'policy ' + policies[i].name + '  match_geo=' + policies[i].geo +
					'  ->  ' + targetLabel(policies[i].target) +
					(policies[i].enabled ? '' : '  [' + _('已停用') + ']'));
		}

		lines.push('');
		lines.push(_('【一键写入将形成的段】'));
		lines.push('  ' + 'config policy ' + CN_POLICY + ' : priority ' + CN_PRIORITY + ', match_geo cn, target ' + cnTarget +
			(cnExists ? '  [' + _('已存在，将被覆盖') + ']' : ''));
		lines.push('  ' + 'config policy ' + NOT_CN_POLICY + ' : priority ' + NOT_CN_PRIORITY + ', match_geo not_cn, target ' + fbTarget +
			(fbExists ? '  [' + _('已存在，将被覆盖') + ']' : ''));

		if (!cnDirect)
			lines.push('  ' + _('同时会把 cn_direct 置为开启'));

		replaceChildren(this.previewNode, [ document.createTextNode(lines.join('\n')) ]);
	},

	refreshForm: function() {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		try {
			var node = this.map.render();

			return Promise.resolve(node).then(function(res) {
				replaceChildren(self.formNode, [ res ]);
			});
		}
		catch (e) {
			return Promise.resolve();
		}
	},

	/* -------------------------------------------------------------- */
	/* 写入 / 删除内置策略                                             */
	/* -------------------------------------------------------------- */

	notify: function(msg, type) {
		ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
	},

	commit: function() {
		return uci.save().then(function() {
			return safeApply();
		}).then(function() {
			return safe(callReconfigure(), null);
		});
	},

	setBusy: function(btn, busy, text) {
		if (!btn)
			return;

		btn.disabled = !!busy;
		btn.textContent = text;
	},

	handleWritePolicies: function(ev) {
		var self = this;

		this.setBusy(this.writeBtn, true, _('正在写入…'));

		/* 先把表单里的值落到 uci，保证策略目标与页面上看到的一致 */
		return Promise.resolve(this.map ? this.map.save() : null).then(function() {
			var cnTarget = geoVal('cn_target', 'main');
			var fbTarget = geoVal('cn_fallback_target', 'balance');

			if (uci.get('smartwan', CN_POLICY) == null)
				uci.add('smartwan', 'policy', CN_POLICY);

			uci.set('smartwan', CN_POLICY, 'enabled', '1');
			uci.set('smartwan', CN_POLICY, 'priority', CN_PRIORITY);
			uci.set('smartwan', CN_POLICY, 'label', _('智能分流：国内直连'));
			uci.set('smartwan', CN_POLICY, 'match_geo', 'cn');
			uci.set('smartwan', CN_POLICY, 'target', cnTarget);
			uci.set('smartwan', CN_POLICY, 'counter', '1');

			if (uci.get('smartwan', NOT_CN_POLICY) == null)
				uci.add('smartwan', 'policy', NOT_CN_POLICY);

			uci.set('smartwan', NOT_CN_POLICY, 'enabled', '1');
			uci.set('smartwan', NOT_CN_POLICY, 'priority', NOT_CN_PRIORITY);
			uci.set('smartwan', NOT_CN_POLICY, 'label', _('智能分流：非国内走备选'));
			uci.set('smartwan', NOT_CN_POLICY, 'match_geo', 'not_cn');
			uci.set('smartwan', NOT_CN_POLICY, 'target', fbTarget);
			uci.set('smartwan', NOT_CN_POLICY, 'counter', '1');

			uci.set('smartwan', 'geo', 'cn_direct', '1');
			uci.set('smartwan', 'geo', 'cn_target', cnTarget);
			uci.set('smartwan', 'geo', 'cn_fallback_target', fbTarget);

			return self.commit();
		}).then(function() {
			self.notify(_('已写入两条内置分流策略并重新下发'), 'info');
		}).catch(function(err) {
			self.notify(_('写入失败：') + errText(err), 'danger');
		}).then(function() {
			self.setBusy(self.writeBtn, false, _('一键写入分流策略'));
			self.updatePreview();
			return self.refreshForm();
		});
	},

	handleRemovePolicies: function(ev) {
		var self = this;

		this.setBusy(this.removeBtn, true, _('正在删除…'));

		return Promise.resolve().then(function() {
			if (uci.get('smartwan', CN_POLICY) != null)
				uci.remove('smartwan', CN_POLICY);

			if (uci.get('smartwan', NOT_CN_POLICY) != null)
				uci.remove('smartwan', NOT_CN_POLICY);

			uci.set('smartwan', 'geo', 'cn_direct', '0');

			return self.commit();
		}).then(function() {
			self.notify(_('已删除内置分流策略并重新下发'), 'info');
		}).catch(function(err) {
			self.notify(_('删除失败：') + errText(err), 'danger');
		}).then(function() {
			self.setBusy(self.removeBtn, false, _('删除内置分流策略'));
			self.updatePreview();
			return self.refreshForm();
		});
	},

	/* -------------------------------------------------------------- */
	/* 保存 / 应用                                                     */
	/* -------------------------------------------------------------- */

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
		}).then(function() {
			self.updatePreview();
			self.notify(_('分流参数已保存，点击「保存并应用」后生效'), 'info');
		}).catch(function(err) {
			self.notify(_('保存失败：') + errText(err), 'danger');
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
		}).then(function() {
			return safeApply();
		}).then(function() {
			return safe(callReconfigure(), null);
		}).then(function() {
			self.notify(_('分流参数已保存并重新下发'), 'info');
			self.updatePreview();
		}).catch(function(err) {
			self.notify(_('保存或应用失败：') + errText(err), 'danger');
		});
	},

	handleReset: function(ev) {
		if (this.map)
			return this.map.reset();

		this.updatePreview();

		return Promise.resolve();
	}
});
