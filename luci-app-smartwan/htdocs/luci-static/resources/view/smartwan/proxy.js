'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';


/*
 * rpcd 的 uci.apply() 在「没有待提交变更」时返回 ubus code 5 (NO_DATA)，
 * 而 LuCI 的 uci.apply() 用 reject:true，会把它抛成「保存或应用失败：... code 5」。
 * 常见触发：点「保存并应用」但值没变、或 map.save() 未产生 diff。
 * 先查 uci.changes()，干净就跳过 apply，避免误报。
 */
function safeApply() {
	return uci.changes().then(function(changes) {
		var clean = true;

		for (var cfg in changes) {
			if (changes[cfg] && changes[cfg].length) {
				clean = false;
				break;
			}
		}

		return clean ? true : uci.apply();
	});
}


/*
 * smartwan 代理兼容页（docs/design-v2.md 第 1 项 14 / 2.1 / 3.3 / 5 / 6 节）
 *
 *   ubus smartwan audit  ->  sw_proxy_audit()：{ ok, detected:[], conflicts:[], advice:[],
 *                            summary:{ …, openbox, openbox_dns_mode }, errors:[] }
 *   uci  settings 段     ->  respect_foreign_mark / mode / proxy_mark /
 *                            reserved_marks / fakeip_cidr / auto_rollback
 *
 * 开关保存后立即 reconfigure，因为模式变化会改变整个 nft 规则集：
 *   respect_foreign_mark=1  已有别人 mark 的包一律 return（保护 OpenClash/sing-box 等）
 *   mode=failover           只做故障切换，不生成 GEO 分流与运营商调度
 *   proxy_mark=0x...        target=proxy 时打的 mark；0x0 表示不打，交给代理插件自己的规则匹配
 *   reserved_marks          代理内核（sing-box / mihomo）自身出站用的 mark，本插件绝不改写
 *   fakeip_cidr             FakeIP 网段，本插件不打 mark，直接交给代理 TUN
 *
 * summary.openbox=true 时页首额外给出「最稳组合」提示与一键套用按钮；
 * summary.openbox_dns_mode='hijack' 时提示域名分流不可靠。
 */

var callAudit = rpc.declare({
	object: 'smartwan',
	method: 'audit',
	reject: true
});

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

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

/* 保留 mark 的合法性检查：空值跳过，其余必须形如 0x2024 */
function validMark(v) {
	return /^0x[0-9a-fA-F]+$/.test(String(v));
}

/*
 * 审计条目可能是字符串，也可能是对象，这里统一成「标题 + 明细」两列。
 * 与 proxy.uc 的 sw_proxy_audit() 返回值对齐：
 *   detected:  [ { name, table, mark, source } ]
 *   conflicts: [ { type, severity, detail, plugin } ]
 *   advice:    [ "中文建议" ]
 *   summary:   { our_mark, our_mask, our_tables, tables, rules4, rules6, ipset_sections }
 *   errors:    [ ... ]
 */
function itemTitle(item) {
	if (item == null)
		return '—';

	if (typeof(item) === 'string')
		return item;

	var keys = [ 'name', 'plugin', 'type', 'kind', 'title' ];

	for (var i = 0; i < keys.length; i++)
		if (item[keys[i]] != null && item[keys[i]] !== '')
			return String(item[keys[i]]);

	return '—';
}

function itemDetail(item) {
	if (item == null || typeof(item) === 'string')
		return '';

	var keys = [ 'detail', 'message', 'msg', 'desc', 'description',
		'table', 'mark', 'source', 'severity', 'path', 'file',
		'evidence', 'rule', 'priority', 'sets', 'set', 'reason', 'hint', 'suggestion' ];

	var parts = [];

	for (var i = 0; i < keys.length; i++) {
		var v = item[keys[i]];

		if (v == null || v === '')
			continue;

		if (Array.isArray(v))
			v = v.join(', ');

		parts.push(String(v));
	}

	if (parts.length)
		return parts.join('；');

	try {
		return JSON.stringify(item);
	}
	catch (e) {
		return String(item);
	}
}

/* 冲突标题：[severity] type · plugin */
function conflictTitle(item) {
	if (item == null)
		return '—';

	if (typeof(item) === 'string')
		return item;

	var parts = [];

	if (item.severity != null && item.severity !== '')
		parts.push('[' + String(item.severity).toUpperCase() + ']');

	if (item.type != null && item.type !== '')
		parts.push(String(item.type));

	if (item.plugin != null && item.plugin !== '')
		parts.push('· ' + String(item.plugin));

	return parts.length ? parts.join(' ') : itemTitle(item);
}

function conflictClass(item) {
	var sev = (item && typeof(item) === 'object') ? String(item.severity || '') : '';

	switch (sev) {
	case 'high':
		return 'alert-message danger';

	case 'medium':
		return 'alert-message warning';

	case 'low':
		return 'alert-message';

	default:
		return 'alert-message danger';
	}
}

/* ------------------------------------------------------------------ */
/* 页面                                                                */
/* ------------------------------------------------------------------ */

return view.extend({
	load: function() {
		loadCSS();

		return Promise.all([
			uci.load('smartwan'),
			safe(callAudit(), null)
		]);
	},

	render: function(data) {
		var self = this;

		this.audit = (data && data[1]) || null;
		this.auditNode = E('div', {}, []);
		this.openboxNode = E('div', {}, []);
		this.formNode = E('div', {}, []);

		this.refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				return self.handleRefresh(ev);
			}
		}, [ _('重新审计') ]);

		this.updateAuditView();
		this.updateOpenboxView();

		var page = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('代理兼容') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('smartwan 与 OpenClash / OpenBox / sing-box / PassWall 共存时，必须避免改动对方已经打过 mark 的流量。这里显示审计结果，并提供几个影响共存的关键开关（含下发失败自动回滚）。')
				]),
				this.openboxNode,
				E('div', { 'class': 'sw-actions' }, [ this.refreshBtn ]),
				this.auditNode
			]),
			this.formNode
		]);

		return Promise.resolve(this.renderSettings()).then(function(formNode) {
			replaceChildren(self.formNode, [ formNode ]);
			return page;
		});
	},

	/* -------------------------------------------------------------- */
	/* uci 表单：config settings                                       */
	/* -------------------------------------------------------------- */

	renderSettings: function() {
		var m, s, o;

		m = new form.Map('smartwan', _('共存设置'),
			_('保存后会立即重新下发数据面。改动 mode 会重建整个 nft 规则集，正在使用的连接由「切换模式」决定是否保留。'));

		s = m.section(form.TypedSection, 'settings', _('代理共存'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'respect_foreign_mark', _('尊重外部 mark'),
			_('开启后，包上已经存在不是本插件设置的 mark 时一律 return，交给代理插件自己的规则处理。接入代理插件时建议保持开启。'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.Flag, 'auto_rollback', _('自动回滚'),
			_('下发后如果原本至少有一条线路在线、而在 1 分钟内全部掉线，自动回滚到上一个快照。'));
		o.default = o.enabled;

		o = s.option(form.ListValue, 'mode', _('工作模式'),
			_('router 做调度与分流；failover 只做多线故障切换（不生成 GEO 分流与运营商调度），代理环境下最安全。'));
		o.value('router', _('router（调度 + 分流）'));
		o.value('failover', _('failover（只做故障切换）'));
		o.default = 'router';
		o.rmempty = false;

		o = s.option(form.Value, 'proxy_mark', _('代理 mark'),
			_('target=proxy 时给流量打的 mark，十六进制，例如 0x200000。填 0x0 表示不打 mark，完全交给代理插件匹配自己的规则。'));
		o.default = '0x0';
		o.placeholder = '0x0';
		o.validate = function(section_id, value) {
			if (value == null || value === '')
				return true;

			if (!validMark(value))
				return _('请填写十六进制 mark，例如 0x0 或 0x200000');

			return true;
		};

		o = s.option(form.DynamicList, 'reserved_marks', _('保留 mark（绝不改写）'),
			_('代理内核（sing-box / mihomo）给自身出站打的 mark，默认 0x2024；改写它会使得代理出站被重新劫持'));
		o.placeholder = '0x2024';
		o.validate = function(section_id, value) {
			if (value == null || value === '')
				return true;

			if (!validMark(value))
				return _('保留 mark 必须是十六进制，例如 0x2024');

			return true;
		};

		o = s.option(form.Value, 'fakeip_cidr', _('FakeIP 网段'),
			_('该网段内的目标一律交给代理内核，本插件不打 mark；不用 FakeIP 时可留空'));
		o.datatype = 'cidr4';
		o.placeholder = '198.19.0.0/16';

		this.map = m;

		return m.render();
	},

	/* -------------------------------------------------------------- */
	/* 审计结果                                                        */
	/* -------------------------------------------------------------- */

	updateAuditView: function() {
		var a = this.audit;
		var nodes = [];

		if (!a) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('无法获取审计结果：smartwand 可能未运行，或 ubus 方法 audit 不可用。')
			]));

			replaceChildren(this.auditNode, nodes);
			return;
		}

		var detected = toArray(a.detected);
		var conflicts = toArray(a.conflicts);
		var advice = toArray(a.advice);
		var errors = toArray(a.errors);
		var summary = (a.summary && typeof(a.summary) === 'object') ? a.summary : null;

		if (summary) {
			var rows = [];
			var pairs = [
				[ _('本插件 mark / 掩码'), String(summary.our_mark || '—') + ' / ' + String(summary.our_mask || '—') ],
				[ _('本插件路由表'), Array.isArray(summary.our_tables) ? (summary.our_tables.join(', ') || '—') : '—' ],
				[ _('系统 nft 表数量'), (summary.tables != null) ? String(summary.tables) : '—' ],
				[ _('ip rule（v4 / v6）'), String((summary.rules4 != null) ? summary.rules4 : '—') + ' / ' +
					String((summary.rules6 != null) ? summary.rules6 : '—') ],
				[ _('dhcp ipset 段数'), (summary.ipset_sections != null) ? String(summary.ipset_sections) : '—' ]
			];

			for (var s = 0; s < pairs.length; s++) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ pairs[s][0] ]),
					E('td', { 'class': 'td' }, [ pairs[s][1] ])
				]));
			}

			nodes.push(E('table', { 'class': 'table' }, rows));
		}

		if (errors.length) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('审计过程中有错误') + '：' + errors.join('；')
			]));
		}

		if (conflicts.length) {
			for (var i = 0; i < conflicts.length; i++) {
				nodes.push(E('div', { 'class': conflictClass(conflicts[i]) }, [
					E('p', {}, [ conflictTitle(conflicts[i]) ]),
					itemDetail(conflicts[i]) ? E('p', {}, [ itemDetail(conflicts[i]) ]) : null
				]));
			}
		}
		else {
			nodes.push(E('div', { 'class': 'alert-message success' }, [
				_('未发现 mark 段、hook 优先级或 DNS 集合名冲突。')
			]));
		}

		nodes.push(E('h3', {}, [ _('检测到的代理插件') ]));

		if (!detected.length) {
			nodes.push(E('div', { 'class': 'alert-message' }, [
				_('没有检测到常见的代理插件（openclash / sing-box / passwall / openbox / mihomo）。')
			]));
		}
		else {
			var drow = [];

			for (var j = 0; j < detected.length; j++) {
				var d = detected[j];
				var plugin = (d && typeof(d) === 'object') ? d : null;

				drow.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ itemTitle(d) ]),
					E('td', { 'class': 'td' }, [ (plugin && plugin.table) ? String(plugin.table) : '—' ]),
					E('td', { 'class': 'td' }, [ (plugin && plugin.mark) ? String(plugin.mark) : '—' ]),
					E('td', { 'class': 'td' }, [ (plugin && plugin.source) ? String(plugin.source) : '—' ])
				]));
			}

			nodes.push(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, [ _('插件') ]),
					E('th', { 'class': 'th' }, [ _('nft 表') ]),
					E('th', { 'class': 'th' }, [ _('冲突的 mark') ]),
					E('th', { 'class': 'th' }, [ _('来源') ])
				])
			].concat(drow)));
		}

		nodes.push(E('h3', {}, [ _('建议') ]));

		if (!advice.length) {
			nodes.push(E('div', { 'class': 'alert-message' }, [
				_('暂无建议。')
			]));
		}
		else {
			for (var k = 0; k < advice.length; k++) {
				nodes.push(E('div', { 'class': 'alert-message warning' }, [
					E('p', {}, [
						(typeof(advice[k]) === 'string') ? advice[k] : itemTitle(advice[k])
					]),
					(typeof(advice[k]) === 'object' && itemDetail(advice[k]))
						? E('p', {}, [ itemDetail(advice[k]) ])
						: null
				]));
			}
		}

		replaceChildren(this.auditNode, nodes);
	},

	/* -------------------------------------------------------------- */
	/* Open-Box 共存提示                                               */
	/* -------------------------------------------------------------- */

	/* 当前组合（uci 实际值，缺省按默认：mode=router、respect_foreign_mark=1、cn_direct=0） */
	openboxState: function() {
		var mode = uci.get('smartwan', 'settings', 'mode');
		var respect = uci.get('smartwan', 'settings', 'respect_foreign_mark');
		var cnDirect = uci.get('smartwan', 'geo', 'cn_direct');

		return {
			mode: (mode == null || mode === '') ? 'router' : String(mode),
			respect_foreign_mark: truthy(respect, true),
			cn_direct: truthy(cnDirect, false)
		};
	},

	updateOpenboxView: function() {
		var self = this;
		var a = this.audit;
		var summary = (a && a.summary && typeof(a.summary) === 'object') ? a.summary : null;
		var nodes = [];

		if (!this.openboxNode)
			return;

		if (!summary || summary.openbox !== true) {
			replaceChildren(this.openboxNode, nodes);
			return;
		}

		var cur = this.openboxState();
		var safest = (cur.mode === 'failover' && cur.respect_foreign_mark === true && cur.cn_direct === false);
		var text = _('检测到 Open-Box。最稳的组合是 mode=failover + respect_foreign_mark=1 + cn_direct=0；当前组合：') +
			' mode=' + cur.mode +
			' / respect_foreign_mark=' + (cur.respect_foreign_mark ? '1' : '0') +
			' / cn_direct=' + (cur.cn_direct ? '1' : '0');

		nodes.push(E('div', { 'class': safest ? 'alert-message success' : 'alert-message' }, [
			E('p', {}, [ text ]),
			E('div', { 'class': 'sw-actions' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						return self.handleApplySafeCombo(ev);
					}
				}, [ safest ? _('已经是「最稳组合」') : _('套用最稳组合') ])
			])
		]));

		if (summary.openbox_dns_mode === 'hijack') {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				E('p', {}, [
					_('Open-Box 当前用防火墙劫持 DNS，本插件的域名分流（dnsmasq nftset）不可靠，建议在 Open-Box 面板改用 dnsmasq 转发模式，或只用 IP 策略')
				])
			]));
		}

		replaceChildren(this.openboxNode, nodes);
	},

	handleApplySafeCombo: function(ev) {
		var self = this;

		function apply() {
			ui.hideModal();

			uci.set('smartwan', 'settings', 'mode', 'failover');
			uci.set('smartwan', 'settings', 'respect_foreign_mark', '1');
			uci.set('smartwan', 'geo', 'cn_direct', '0');

			return uci.save().then(function() {
				return safeApply();
			}).then(function() {
				return safe(callReconfigure(), null);
			}).then(function() {
				self.notify(_('已套用最稳组合（mode=failover、respect_foreign_mark=1、cn_direct=0）并重新下发'), 'info');
				return self.refreshForm();
			}).then(function() {
				self.updateOpenboxView();

				return safe(callAudit(), null).then(function(res) {
					if (res) {
						self.audit = res;
						self.updateAuditView();
						self.updateOpenboxView();
					}
				});
			}).catch(function(err) {
				self.notify(_('套用最稳组合失败：') + errText(err), 'danger');
			});
		}

		ui.showModal(_('套用最稳组合'), [
			E('p', {}, [
				_('将要写入下面三个值并立刻重新下发数据面（回滚可用「工具 → 快照」）：')
			]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ 'settings.mode' ]),
					E('td', { 'class': 'td' }, [ _('router → failover（只做故障切换）') ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ 'settings.respect_foreign_mark' ]),
					E('td', { 'class': 'td' }, [ '→ 1' ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ 'geo.cn_direct' ]),
					E('td', { 'class': 'td' }, [ '→ 0' + _('（不再生成国内分流）') ])
				])
			]),
			E('div', { 'class': 'alert-message warning' }, [
				_('这会关闭国内直连分流与运营商调度；需要分流时请改用「分流模板」页手工开启。确认继续吗？')
			]),
			E('div', { 'class': 'right' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button',
					'click': ui.hideModal
				}, [ _('取消') ]),
				' ',
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-negative',
					'click': apply
				}, [ _('确认套用') ])
			])
		]);

		return Promise.resolve();
	},

	/* 套用后让表单项显示新值（重新渲染本页的 form，不动状态区/审计区） */
	refreshForm: function() {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		try {
			return Promise.resolve(this.map.render()).then(function(node) {
				if (self.formNode)
					replaceChildren(self.formNode, [ node ]);
			});
		}
		catch (e) {
			return Promise.resolve();
		}
	},

	/* 保留 mark 里的非法项（保存前兜底校验，DynamicList 的逐项 validate 因版本而异） */
	reservedMarkIssues: function() {
		var list = toArray(uci.get('smartwan', 'settings', 'reserved_marks'));
		var bad = [];

		for (var i = 0; i < list.length; i++) {
			var v = String(list[i]).replace(/^\s+|\s+$/g, '');

			if (v === '')
				continue;

			if (!validMark(v))
				bad.push(v);
		}

		return bad;
	},

	handleRefresh: function(ev) {
		var self = this;

		if (this.refreshBtn)
			this.refreshBtn.disabled = true;

		return safe(callAudit(), null).then(function(res) {
			self.audit = res;
			self.updateAuditView();
			self.updateOpenboxView();

			if (!res)
				self.notify(_('审计失败：ubus 方法 audit 不可用'), 'danger');
		}).catch(function(err) {
			self.notify(_('审计失败：') + errText(err), 'danger');
		}).then(function() {
			if (self.refreshBtn)
				self.refreshBtn.disabled = false;
		});
	},

	/* -------------------------------------------------------------- */
	/* 保存 / 应用                                                     */
	/* -------------------------------------------------------------- */

	notify: function(msg, type) {
		ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
	},

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			var bad = self.reservedMarkIssues();

			if (bad.length) {
				self.notify(_('保留 mark 必须是十六进制，例如 0x2024') + '：' + bad.join(', ') + '；' + _('本次未保存'), 'danger');
				return false;
			}

			return uci.save().then(function() { return true; });
		}).then(function(ok) {
			if (ok)
				self.notify(_('共存设置已保存，点击「保存并应用」后重新下发'), 'info');
		}).catch(function(err) {
			self.notify(_('保存失败：') + errText(err), 'danger');
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			var bad = self.reservedMarkIssues();

			if (bad.length) {
				self.notify(_('保留 mark 必须是十六进制，例如 0x2024') + '：' + bad.join(', ') + '；' + _('本次未应用'), 'danger');
				return false;
			}

			return uci.save().then(function() {
				return safeApply();
			}).then(function() {
				return safe(callReconfigure(), null);
			}).then(function() {
				self.notify(_('共存设置已保存并重新下发'), 'info');

				/* 模式或 mark 变化后审计结论可能不同，顺手刷新一次 */
				return safe(callAudit(), null).then(function(res) {
					self.audit = res;
					self.updateAuditView();
					self.updateOpenboxView();
				});
			}).then(function() {
				return true;
			});
		}).catch(function(err) {
			self.notify(_('保存或应用失败：') + errText(err), 'danger');
		});
	},

	handleReset: function(ev) {
		if (this.map)
			return this.map.reset();

		return Promise.resolve();
	}
});
