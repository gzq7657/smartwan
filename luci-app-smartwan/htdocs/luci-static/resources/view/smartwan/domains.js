'use strict';
'require view';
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
 * smartwan 域名分流页
 *
 * 只读汇总各策略上的 dst_domain，并按策略分组显示；
 * 支持把一段文本批量导入（追加/覆盖）到指定策略的 dst_domain 列表。
 *
 * 页面顶部是「自建解析状态」面板：smartwan 自己向上游 DNS 解析这些域名，
 * 把真实 IP 写进 nft 集合（d_<策略名>_v4 / _v6），这样域名策略在代理之前就能命中真实 IP，
 * 不依赖 dnsmasq 的 nftset（dnsmasq-full），下发流程见 docs/design-v2.md 2.6。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var callDnsStatus = rpc.declare({
	object: 'smartwan',
	method: 'dns_status',
	reject: true
});

var callDnsResolve = rpc.declare({
	object: 'smartwan',
	method: 'dns_resolve',
	reject: true
});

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

	if (typeof(err) == 'string')
		return err;

	if (err.message != null)
		return String(err.message);

	return String(err);
}

function safe(promise, fallback) {
	return promise.then(function(res) {
		return (res != null) ? res : fallback;
	}).catch(function() {
		return fallback;
	});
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

function toInt(v, def) {
	var n = parseInt(v, 10);

	return isNaN(n) ? def : n;
}

function toArray(v) {
	if (v == null)
		return [];

	if (Array.isArray(v))
		return v.slice(0);

	return [ String(v) ];
}

function pad2(n) {
	return (n < 10) ? '0' + n : String(n);
}

/* 解析时间戳（秒或毫秒都兼容）转成本地时间字符串 */
function fmtTime(v) {
	if (v == null || v === '')
		return '—';

	var n = Number(v);

	if (isNaN(n) || n <= 0)
		return '—';

	var ms = (n < 1e11) ? n * 1000 : n;
	var d = new Date(ms);

	if (isNaN(d.getTime()))
		return '—';

	return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
		' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

/* dns_mode 的四种取值 → 中文说明（与设置页下拉保持一致） */
var DNS_MODE_TEXT = {
	off: '只用 dnsmasq nftset（不做自建解析）',
	self: '自建解析优先（不写 dnsmasq nftset）',
	both: '自建解析与 dnsmasq nftset 并存',
	own: '完全自给自足（含线路探测域名）'
};

function modeText(id) {
	var key = String(id == null ? '' : id);
	var text = DNS_MODE_TEXT[key];

	if (text)
		return _(text);

	return key ? key : '—';
}

/* 出口线路：auto / none 有固定含义，其余就是具体线路名 */
function lineText(id) {
	var line = String(id == null ? 'auto' : id);

	if (line === 'auto')
		return _('auto（第一条可调度线路）');

	if (line === 'none')
		return _('none（不打标，走主路由表）');

	return line;
}

function orderedPolicies() {
	var list = [];

	uci.sections('smartwan', 'policy', function(section, name) {
		list.push({
			name: name,
			priority: toInt(section.priority, 100),
			index: toInt(section['.index'], 0),
			label: section.label || '',
			target: section.target || 'balance',
			domains: toArray(section.dst_domain)
		});
	});

	list.sort(function(a, b) {
		if (a.priority != b.priority)
			return a.priority - b.priority;

		return a.index - b.index;
	});

	return list;
}

/* 把粘贴的文本切成域名列表，过滤非法项 */
function parseDomains(text) {
	var raw = String(text || '').split(/[\s,;、]+/);
	var valid = [];
	var invalid = [];
	var seen = {};

	for (var i = 0; i < raw.length; i++) {
		var token = raw[i].replace(/^\s+|\s+$/g, '');

		if (!token)
			continue;

		var lower = token.toLowerCase();

		if (seen[lower])
			continue;

		if (!/^[A-Za-z0-9*.][A-Za-z0-9*._-]*$/.test(token) || token.length > 253 || token.indexOf('.') < 0) {
			invalid.push(token);
			continue;
		}

		seen[lower] = true;
		valid.push(lower);
	}

	return { valid: valid, invalid: invalid };
}

return view.extend({
	load: function() {
		loadCSS();

		return Promise.all([
			uci.load('smartwan'),
			safe(callDnsStatus(), null)
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	render: function(data) {
		var self = this;

		this.dns = (data && data[1]) || null;

		this.summaryNode = E('div', {}, []);
		this.updateSummary();

		this.dnsNode = E('div', {}, []);
		this.resolveBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'click': function(ev) {
				return self.handleResolve(ev);
			}
		}, [ _('立即解析') ]);

		this.updateDnsPanel();

		this.select = E('select', { 'class': 'cbi-input-select' }, []);
		this.textarea = E('textarea', {
			'class': 'cbi-input-textarea sw-import-text',
			'rows': '8',
			'placeholder': _('每行一个域名，也可以用空格或逗号分隔；例如：example.com / www.example.com / netflix.com')
		}, []);

		var actions = E('div', { 'class': 'sw-actions' }, [
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-apply',
				'click': function(ev) {
					return self.importDomains(true);
				}
			}, [ _('追加导入') ]),
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) {
					return self.importDomains(false);
				}
			}, [ _('覆盖导入') ]),
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-reset',
				'click': function(ev) {
					return self.clearSelected();
				}
			}, [ _('清空该策略的域名') ])
		]);

		this.updateSelect();

		return E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('域名分流') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('这里汇总所有策略上的目的域名（dst_domain），并按策略分组显示。域名集合既可以由 dnsmasq 的 nftset 填充（需要 dnsmasq-full），也可以由 smartwan 自建解析写入真实 IP，两者写的是同一个集合；当前状态见下方「自建解析状态」。')
				]),
				this.summaryNode
			]),
			this.renderDnsPanel(),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('批量导入') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('把域名列表粘贴到下面的文本框，选择目标策略后点击「追加导入」或「覆盖导入」。导入后会自动保存配置并重新下发。')
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('目标策略') ]),
					E('div', { 'class': 'cbi-value-field' }, [
						this.select,
						E('div', { 'class': 'cbi-value-description' }, [
							_('选择要写入 dst_domain 的策略。')
						])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('域名列表') ]),
					E('div', { 'class': 'cbi-value-field' }, [ this.textarea ])
				]),
				actions
			])
		]);
	},

	/* --------------------------------------------------------------- */
	/* 自建解析状态                                                    */
	/* --------------------------------------------------------------- */

	renderDnsPanel: function() {
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('自建解析状态') ]),
			E('div', { 'class': 'cbi-section-descr' }, [
				_('smartwan 自己向上游 DNS 解析策略里的域名，把真实 IP 写进 nft 集合（d_<策略名>_v4 / d_<策略名>_v6），域名策略因此在代理之前就能命中真实 IP，不再依赖 dnsmasq 的 nftset。')
			]),
			this.dnsNode,
			E('div', { 'class': 'sw-actions' }, [ this.resolveBtn ])
		]);
	},

	dnsRow: function(label, value) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td sw-label' }, [ label ]),
			E('td', { 'class': 'td' }, [ value ])
		]);
	},

	updateDnsPanel: function() {
		var st = this.dns;
		var nodes = [];

		if (!st) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('无法获取自建解析状态：smartwand 可能未运行，或 ubus 方法 dns_status 不可用。')
			]));
			replaceChildren(this.dnsNode, nodes);
			return;
		}

		/* dns_mode=off 时后端不解析，集合只能靠 dnsmasq nftset；按钮仍然可点，
		   dns_resolve 会返回 skipped + reason，页面上把原因显示出来 */
		if (st.enabled !== true) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('未启用自建解析（dns_mode=off），域名集合由 dnsmasq nftset 填充')
			]));
		}

		var detail = (st.detail != null) ? st.detail : {};
		var servers = toArray(st.servers);

		nodes.push(E('table', { 'class': 'table' }, [
			this.dnsRow(_('解析模式'), modeText(st.mode)),
			this.dnsRow(_('上游 DNS'), servers.length ? servers.join('、') : _('未配置')),
			this.dnsRow(_('刷新周期'), String(toInt(st.refresh, 0)) + ' ' + _('秒')),
			this.dnsRow(_('出口线路'), lineText(st.line)),
			this.dnsRow(_('最近解析'), fmtTime(st.at)),
			this.dnsRow(_('写入集合'),
				String(toInt(st.sets, 0)) + ' ' + _('个集合') + ' · ' +
				String(toInt(st.elements, 0)) + ' ' + _('个元素')),
			this.dnsRow(_('域名'),
				_('成功') + ' ' + String(toInt(st.ok_domains, 0)) + ' · ' +
				_('失败') + ' ' + String(toInt(st.bad_domains, 0)) + ' · ' +
				_('共') + ' ' + String(toInt(st.domains, 0))),
			this.dnsRow(_('地址数'),
				'v4 ' + String(toInt(st.v4_addrs, 0)) + ' · v6 ' + String(toInt(st.v6_addrs, 0)))
		]));

		var errors = toArray(st.errors);

		if (errors.length) {
			var errNodes = [ E('strong', {}, [ _('解析错误') ]) ];

			for (var i = 0; i < errors.length; i++)
				errNodes.push(E('div', {}, [ '· ' + String(errors[i]) ]));

			nodes.push(E('div', { 'class': 'alert-message danger' }, errNodes));
		}

		var domains = (detail.domains != null) ? detail.domains : {};
		var names = [];

		for (var name in domains) {
			if (Object.prototype.hasOwnProperty.call(domains, name))
				names.push(name);
		}

		names.sort();

		if (!names.length) {
			nodes.push(E('div', { 'class': 'alert-message' }, [
				_('还没有解析结果。点下面的「立即解析」立刻解析一次。')
			]));
		}
		else {
			var rows = [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, [ _('域名') ]),
					E('th', { 'class': 'th' }, [ _('策略') ]),
					E('th', { 'class': 'th' }, [ _('v4 地址') ]),
					E('th', { 'class': 'th' }, [ _('v6 地址') ]),
					E('th', { 'class': 'th' }, [ _('上游') ]),
					E('th', { 'class': 'th' }, [ _('状态') ]),
					E('th', { 'class': 'th' }, [ _('解析时间') ])
				])
			];

			for (var j = 0; j < names.length; j++) {
				var key = names[j];
				var info = (domains[key] != null) ? domains[key] : {};
				var v4 = toArray(info.v4);
				var v6 = toArray(info.v6);
				var state = (info.ok === true)
					? _('成功')
					: _('失败') + ((info.error != null && String(info.error) !== '') ? '：' + String(info.error) : '');

				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ E('code', {}, [ key ]) ]),
					E('td', { 'class': 'td' }, [
						(info.policy != null && String(info.policy) !== '') ? String(info.policy) : '—'
					]),
					E('td', { 'class': 'td' }, [ v4.length ? v4.join(', ') : '—' ]),
					E('td', { 'class': 'td' }, [ v6.length ? v6.join(', ') : '—' ]),
					E('td', { 'class': 'td' }, [
						(info.server != null && String(info.server) !== '') ? String(info.server) : '—'
					]),
					E('td', { 'class': 'td' }, [ state ]),
					E('td', { 'class': 'td' }, [ fmtTime(info.at) ])
				]));
			}

			nodes.push(E('table', { 'class': 'table' }, rows));
		}

		replaceChildren(this.dnsNode, nodes);
	},

	refreshDns: function() {
		var self = this;

		return safe(callDnsStatus(), null).then(function(res) {
			if (res) {
				self.dns = res;
				self.updateDnsPanel();
			}

			return res;
		});
	},

	setBusy: function(btn, busy, text) {
		if (!btn)
			return;

		btn.disabled = !!busy;
		btn.textContent = text;
	},

	/* 「立即解析」：强制重新解析一次，期间禁用按钮，结束后刷新面板并提示错误 */
	handleResolve: function(ev) {
		var self = this;

		this.setBusy(this.resolveBtn, true, _('正在解析…'));

		return Promise.resolve(callDnsResolve()).then(function(res) {
			var errors = toArray(res && res.errors);

			if (res && res.skipped === true) {
				self.notify(_('本次没有解析：') + ((res.reason != null) ? String(res.reason) : _('未知原因')), 'warning');
			}
			else if (res && res.ok !== true) {
				self.notify(_('解析失败，详情见下方错误列表'), 'danger');
			}
			else {
				self.notify(_('已重新解析') + ' ' + String(toInt(res && res.domains, 0)) + ' ' +
					_('个域名，写入') + ' ' + String(toInt(res && res.sets, 0)) + ' ' + _('个集合'), 'info');
			}

			for (var i = 0; i < errors.length; i++)
				self.notify(_('解析错误：') + String(errors[i]), 'warning');

			return self.refreshDns();
		}).catch(function(err) {
			self.notify(_('解析失败：') + errText(err), 'danger');

			return self.refreshDns();
		}).then(function() {
			self.setBusy(self.resolveBtn, false, _('立即解析'));

			return null;
		});
	},

	/* --------------------------------------------------------------- */
	/* 汇总                                                            */
	/* --------------------------------------------------------------- */

	updateSummary: function() {
		var list = orderedPolicies();
		var total = 0;
		var nodes = [];

		for (var i = 0; i < list.length; i++)
			total += list[i].domains.length;

		nodes.push(E('div', { 'class': 'alert-message' }, [
			_('共有') + ' ' + String(total) + ' ' + _('条域名规则，分布在') + ' ' +
			String(list.length) + ' ' + _('个策略中。')
		]));

		if (!total) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('还没有配置任何域名。请在下方批量导入，或到「策略路由」页给某个策略添加目的域名。')
			]));
		}

		for (var j = 0; j < list.length; j++) {
			var policy = list[j];

			if (!policy.domains.length)
				continue;

			var chips = [];

			for (var k = 0; k < policy.domains.length; k++) {
				chips.push(E('span', { 'class': 'sw-chip' }, [ String(policy.domains[k]) ]));

				if (k < (policy.domains.length - 1))
					chips.push(document.createTextNode(' '));
			}

			nodes.push(E('div', { 'class': 'cbi-section sw-domain-group' }, [
				E('h4', {}, [
					(policy.label ? policy.label + ' (' + policy.name + ')' : policy.name) +
					'  →  ' + String(policy.target)
				]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('优先级') + ' ' + String(policy.priority) + ' · ' +
					String(policy.domains.length) + ' ' + _('条域名')
				]),
				E('div', { 'class': 'sw-chips' }, chips)
			]));
		}

		replaceChildren(this.summaryNode, nodes);
	},

	updateSelect: function() {
		if (!this.select)
			return;

		var list = orderedPolicies();
		var options = [];

		for (var i = 0; i < list.length; i++) {
			var text = (list[i].label ? list[i].label + ' (' + list[i].name + ')' : list[i].name) +
				' · ' + _('优先级') + ' ' + String(list[i].priority) +
				' · ' + String(list[i].domains.length) + ' ' + _('条域名');

			options.push(E('option', { 'value': list[i].name }, [ text ]));
		}

		if (!options.length)
			options.push(E('option', { 'value': '' }, [ _('还没有任何策略，请先在「策略路由」页添加') ]));

		replaceChildren(this.select, options);
	},

	/* --------------------------------------------------------------- */
	/* 写入                                                            */
	/* --------------------------------------------------------------- */

	selectedPolicy: function() {
		return this.select ? String(this.select.value || '') : '';
	},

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

	importDomains: function(append) {
		var self = this;
		var name = this.selectedPolicy();

		if (!name) {
			this.notify(_('请先选择目标策略'), 'warning');
			return Promise.resolve();
		}

		if (uci.get('smartwan', name) == null) {
			this.notify(_('目标策略不存在'), 'warning');
			return Promise.resolve();
		}

		var parsed = parseDomains(this.textarea ? this.textarea.value : '');
		var list = append ? toArray(uci.get('smartwan', name, 'dst_domain')) : [];
		var have = {};

		for (var i = 0; i < list.length; i++)
			have[String(list[i]).toLowerCase()] = true;

		var added = 0;

		for (var j = 0; j < parsed.valid.length; j++) {
			if (have[parsed.valid[j]])
				continue;

			have[parsed.valid[j]] = true;
			list.push(parsed.valid[j]);
			added++;
		}

		if (!parsed.valid.length) {
			this.notify(_('没有解析到合法域名'), 'warning');
			return Promise.resolve();
		}

		uci.set('smartwan', name, 'dst_domain', list.length ? list : null);

		return this.commit().then(function() {
			if (self.textarea)
				self.textarea.value = '';

			self.updateSummary();
			self.updateSelect();

			self.notify(_('已导入') + ' ' + String(added) + ' ' + _('条域名，并重新下发'), 'info');

			if (parsed.invalid.length)
				self.notify(_('以下内容不是合法域名，已跳过：') + ' ' + parsed.invalid.join(' '), 'warning');
		}).catch(function(err) {
			self.notify(_('导入失败：') + errText(err), 'danger');
		});
	},

	clearSelected: function() {
		var self = this;
		var name = this.selectedPolicy();

		if (!name || uci.get('smartwan', name) == null) {
			this.notify(_('请先选择目标策略'), 'warning');
			return Promise.resolve();
		}

		uci.set('smartwan', name, 'dst_domain', null);

		return this.commit().then(function() {
			self.updateSummary();
			self.updateSelect();
			self.notify(_('已清空该策略的域名'), 'info');
		}).catch(function(err) {
			self.notify(_('清空失败：') + errText(err), 'danger');
		});
	}
});
