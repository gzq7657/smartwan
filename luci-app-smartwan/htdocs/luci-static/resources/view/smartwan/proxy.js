'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require poll';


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

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
	reject: true
});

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

/* 秒 → 「1 天 2 小时 3 分」 */
function fmtDuration(sec) {
	sec = Number(sec) || 0;

	if (sec < 60)
		return sec + ' ' + _('秒');

	var m = Math.floor(sec / 60);
	var h = Math.floor(m / 60);
	var d = Math.floor(h / 24);

	if (d > 0)
		return d + ' ' + _('天') + ' ' + (h % 24) + ' ' + _('小时');

	if (h > 0)
		return h + ' ' + _('小时') + ' ' + (m % 60) + ' ' + _('分');

	return m + ' ' + _('分');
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
			safe(callAudit(), null),
			safe(callStatus(), null)
		]);
	},

	render: function(data) {
		var self = this;

		this.audit = (data && data[1]) || null;
		this.state = (data && data[2]) || null;
		this.auditNode = E('div', {}, []);
		this.openboxNode = E('div', {}, []);
		this.procNode = E('div', {}, []);

		this.refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				return self.handleRefresh(ev);
			}
		}, [ _('重新审计') ]);

		this.updateAuditView();
		this.updateOpenboxView();
		this.updateProcView();

		var page = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('兼容提醒') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('smartwan 与 OpenClash / OpenBox / sing-box / PassWall 共存时，必须避免改动对方已经打过 mark 的流量。本页只做只读审计与 Open-Box 专项检测；'
					  + '影响共存的关键开关（尊重外部 mark、工作模式、代理 mark、保留 mark、FakeIP、代理出站选路等）已移到「策略路由」页的「代理兼容设置」里。')
				]),
				this.procNode,
				this.openboxNode,
				E('div', { 'class': 'sw-actions' }, [ this.refreshBtn ]),
				this.auditNode
			])
		]);

		/* 进程状态变化很快（更新/重启），5 秒刷一次 */
		poll.add(function() {
			return safe(callStatus(), null).then(function(res) {
				if (res) {
					self.state = res;
					self.updateProcView();
				}
			});
		}, 5);

		return Promise.resolve(page);
	},

	/* -------------------------------------------------------------- */
	/* uci 表单：config settings                                       */
	/* -------------------------------------------------------------- */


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

	/* -------------------------------------------------------------- */
	/* Open-Box 内核进程 / 出口绑定自愈服务状态                        */
	/* -------------------------------------------------------------- */

	updateProcView: function() {
		if (!this.procNode)
			return;

		var st = this.state || {};
		var p = st.openbox_proc || null;
		var nodes = [];

		if (!p) {
			replaceChildren(this.procNode, []);
			return;
		}

		var kernel = p.kernel ? String(p.kernel) : '';
		var phase = p.phase ? String(p.phase) : '';
		var pid = p.pid ? String(p.pid) : '';
		var uptime = (p.uptime != null) ? Number(p.uptime) : null;
		var left = (p.settle_left != null) ? Number(p.settle_left) : null;
		var fixed = (p.fixed != null) ? Number(p.fixed) : 0;
		var svc = (p.service === true);
		var en = (p.enabled !== false);

		/* 阶段 → 中文 + 颜色 */
		var phaseText = _('未知'), phaseColor = 'inherit';

		if (!kernel) {
			phaseText = _('内核未运行（面板正在更新/重启，或未启用代理）');
			phaseColor = '#9e9e9e';
		}
		else if (phase === 'settling') {
			phaseText = _('内核刚启动/重启，等待稳定') + ((left != null && left > 0) ? '（还需 ' + left + ' 秒）' : '');
			phaseColor = '#ff9800';
		}
		else if (phase === 'fixing') {
			phaseText = _('正在修正出口绑定并重启内核…');
			phaseColor = '#2196f3';
		}
		else if (phase === 'ok') {
			phaseText = _('出口绑定已关闭（策略路由对代理出站生效）');
			phaseColor = '#2e7d32';
		}
		else if (phase === 'disabled') {
			phaseText = _('自愈服务已停用');
			phaseColor = '#9e9e9e';
		}

		var rows = [];

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('当前内核') ]),
			E('td', { 'class': 'td' }, [ E('code', {}, [ kernel || '—' ]) ])
		]));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('进程 PID') ]),
			E('td', { 'class': 'td' }, [ E('code', {}, [ pid || '—' ]) ])
		]));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('已运行') ]),
			E('td', { 'class': 'td' }, [ (uptime != null && uptime > 0) ? fmtDuration(uptime) : '—' ])
		]));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('状态') ]),
			E('td', { 'class': 'td' }, [
				E('span', { 'style': 'color:' + phaseColor + ';font-weight:600;' }, [ phaseText ])
			])
		]));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('自愈服务') ]),
			E('td', { 'class': 'td' }, [
				en
					? (svc
						? E('span', { 'style': 'color:#2e7d32;' }, [ _('运行中') ])
						: E('span', { 'style': 'color:#c62828;' }, [ _('已启用但进程不在（检查 /etc/init.d/openbox-detach-iface）') ]))
					: E('span', { 'style': 'opacity:.6;' }, [ _('已停用（开关在「策略路由」页的「代理兼容设置」）') ])
			])
		]));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('累计修正次数') ]),
			E('td', { 'class': 'td' }, [ String(fixed) ])
		]));

		nodes.push(E('h3', {}, [ _('Open-Box 内核进程') ]));
		nodes.push(E('div', { 'class': 'cbi-section-descr' }, [
			_('Open-Box 更新频繁，每次更新/保存都会重新生成配置并把「自动检测出口网卡」写回开启，'
			  + '这会让本插件的策略路由对代理出站失效。自愈服务会盯住内核 PID，等它稳定后再修正，'
			  + '不会在更新过程中打断面板。这里可以看到它当前在做什么。')
		]));
		nodes.push(E('table', { 'class': 'table' }, rows));

		replaceChildren(this.procNode, nodes);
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
				self.notify(_('已套用最稳组合（mode=failover、respect_foreign_mark=1、cn_direct=0）并重新下发；这些开关现在在「策略路由」页的「代理兼容设置」里'), 'info');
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

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
