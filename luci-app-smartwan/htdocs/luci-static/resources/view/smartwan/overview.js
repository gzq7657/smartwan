'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require poll';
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
 * smartwan 概览页
 *
 * 数据来源：
 *   ubus smartwan status   —— 运行态（线路状态、速率计数、覆盖模式、下发代数）
 *   ubus smartwan log      —— 事件日志尾
 *   ubus smartwan reconfigure / switch / flush / probe —— 操作
 *   uci smartwan           —— 线路定义（顺序、显示名、全局设置）
 *
 * 速率为客户端差分计算：两条采样之间的 (rx_bytes, tx_bytes) 增量 / 时间差。
 */

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
	reject: true
});

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var callSwitch = rpc.declare({
	object: 'smartwan',
	method: 'switch',
	params: [ 'interface' ],
	reject: true
});

var callFlush = rpc.declare({
	object: 'smartwan',
	method: 'flush',
	params: [ 'interface' ],
	reject: true
});

var callFlushAll = rpc.declare({
	object: 'smartwan',
	method: 'flush',
	reject: true
});

var callProbe = rpc.declare({
	object: 'smartwan',
	method: 'probe',
	params: [ 'interface' ],
	reject: true
});

var callVersion = rpc.declare({
	object: 'smartwan',
	method: 'version',
	reject: true
});

var callUpdateCheck = rpc.declare({
	object: 'smartwan',
	method: 'update_check',
	reject: true
});

var callUpdateStatus = rpc.declare({
	object: 'smartwan',
	method: 'update_status',
	reject: true
});

var callUpdateDo = rpc.declare({
	object: 'smartwan',
	method: 'update_do',
	reject: true
});

var callDepsStatus = rpc.declare({
	object: 'smartwan',
	method: 'deps_status',
	reject: true
});

var callDepsInstall = rpc.declare({
	object: 'smartwan',
	method: 'deps_install',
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

function num(v) {
	var n = Number(v);

	return isNaN(n) ? 0 : n;
}

function safe(promise, fallback) {
	return promise.then(function(res) {
		return (res != null) ? res : fallback;
	}).catch(function() {
		return fallback;
	});
}

function errText(err) {
	if (err == null)
		return '';

	if (typeof(err) == 'string')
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

function replaceChildren(node, children) {
	if (!node)
		return;

	while (node.firstChild)
		node.removeChild(node.firstChild);

	for (var i = 0; i < children.length; i++)
		if (children[i] != null)
			node.appendChild(children[i]);
}

function cellRow(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td sw-label' }, [ label ]),
		E('td', { 'class': 'td' }, [ (value != null && value !== '') ? value : '—' ])
	]);
}

function fmtBytes(v) {
	var units = [ 'B', 'KB', 'MB', 'GB', 'TB' ];
	var n = num(v);
	var i = 0;

	while (n >= 1024 && i < (units.length - 1)) {
		n = n / 1024;
		i++;
	}

	return n.toFixed(i === 0 ? 0 : 2) + ' ' + units[i];
}

function fmtSpeed(v) {
	if (v == null)
		return '—';

	return fmtBytes(v) + '/s';
}

function fmtDuration(sec) {
	var s = Math.floor(num(sec));

	if (!sec)
		return '—';

	if (s < 60)
		return s + ' ' + _('秒');

	var m = Math.floor(s / 60);

	if (m < 60)
		return m + ' ' + _('分钟');

	var h = Math.floor(m / 60);

	if (h < 24)
		return h + ' ' + _('小时');

	return Math.floor(h / 24) + ' ' + _('天');
}

function stateText(state) {
	switch (state) {
	case 'online':
		return _('在线');

	case 'degraded':
		return _('质量差');

	case 'offline':
		return _('离线');

	case 'disabled':
		return _('未启用');

	default:
		return _('未知');
	}
}

function stateClass(state) {
	switch (state) {
	case 'online':
		return 'alert-message success';

	case 'degraded':
		return 'alert-message warning';

	case 'offline':
		return 'alert-message danger';

	default:
		return 'alert-message';
	}
}

function latencyText(info) {
	if (!info || info.latency == null)
		return '—';

	return String(info.latency) + ' ms';
}

function lossText(info) {
	if (!info || info.loss == null)
		return '—';

	return String(info.loss) + ' %';
}

function probesText(info) {
	var probes = (info && info.probes) || [];
	var out = [];

	for (var i = 0; i < probes.length; i++) {
		var p = probes[i] || {};
		var s = String(p.target || '?');

		s += p.ok ? ' ✓ ' : ' ✗ ';

		if (p.rtt != null)
			s += String(p.rtt) + 'ms';

		if (p.loss != null)
			s += ' ' + String(p.loss) + '%';

		out.push(s);
	}

	return out.length ? out.join('  ') : '—';
}

/* ------------------------------------------------------------------ */
/* 页面                                                                */
/* ------------------------------------------------------------------ */

return view.extend({
	load: function() {
		loadCSS();

		return Promise.all([
			uci.load('smartwan'),
			safe(callStatus(), null),
			safe(callVersion(), null),
			safe(callDepsStatus(), null)
		]);
	},

	render: function(data) {
		var self = this;

		this.state = (data && data[1]) || null;
		this.ver = (data && data[2]) || null;
		this.deps = (data && data[3]) || null;
		this.samples = {};

		this.summaryNode = E('div', { 'class': 'sw-summary' }, []);
		this.versionNode = E('div', { 'class': 'sw-version' }, []);
		this.depsNode = E('div', { 'class': 'sw-deps' }, []);
		this.cardsNode = E('div', { 'class': 'sw-cards' }, []);
		this.proxyRoutesNode = E('div', { 'class': 'sw-proxy-routes' }, []);

		this.updateSummary();
		this.updateVersionView();
		this.updateDepsView();
		this.updateCards();
		this.updateProxyRoutes();

		/* 标题旁的版本徽章：进页面第一眼就能看到当前跑的是哪个版本 */
		this.titleBadge = E('span', { 'class': 'sw-ver-badge' }, []);

		var page = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('多线负载概览'), ' ', this.titleBadge ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('版本与在线更新在最上面，其次才是运行依赖与线路状态。数据来自 ubus 对象 smartwan，每 3 秒自动刷新。')
				]),
				E('h3', {}, [ _('插件版本与在线更新') ]),
				this.versionNode,
				this.summaryNode,
				E('h3', {}, [ _('运行依赖') ]),
				this.depsNode,
				E('h3', {}, [ _('线路状态') ]),
				this.cardsNode,
				E('h3', {}, [ _('代理出站选路明细') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('代理内核（Open-Box / sing-box / mihomo）连到每个代理服务器时，实际从哪条线路出去。'
					  + '「实际」来自连接跟踪里会话的源地址（PPPoE 每条线路有独立源地址），'
					  + '「策略要求」是本插件为该目标生成的 ip rule。两者不一致说明内核用 SO_BINDTODEVICE 绕过了路由策略，'
					  + '可开启「策略路由」页「代理兼容设置」里的「关闭内核的「出口网卡绑定」」。')
				]),
				this.proxyRoutesNode
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'cbi-section-descr' }, [
					_('运行日志见'),
					' ',
					E('a', { 'href': L.url('admin/network/smartwan/log') }, [ _('「运行日志」') ]),
					' ',
					_('页；全局参数（总开关、IPv6、fwmark 基址、切换模式）在'),
					' ',
					E('a', { 'href': L.url('admin/network/smartwan/settings') }, [ _('「全局设置」') ]),
					' ',
					_('页修改。')
				])
			])
		]);

		poll.add(function() { return self.refreshStatus(); }, 3);

		return Promise.resolve(page);
	},

	/* -------------------------------------------------------------- */

	updateSummary: function() {
		var self = this;
		var st = this.state;
		var nodes = [];

		if (!st) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('无法获取运行状态：smartwand 可能未运行，或 ubus 对象 smartwan 不可用。以下信息仅来自配置文件。')
			]));
		}
		else {
			nodes.push(E('div', { 'class': st.enabled ? 'alert-message success' : 'alert-message warning' }, [
				st.enabled ? _('多线负载已启用') : _('多线负载已停用（配置已保存但未下发）')
			]));
		}

		nodes.push(E('table', { 'class': 'table' }, [
			cellRow(_('运行时间'), st ? fmtDuration(st.uptime) : '—'),
			cellRow(_('下发代数'), (st && st.generation != null) ? String(st.generation) : '—'),
			cellRow(_('数据面状态'), (st && st.applied && st.applied.nft) ? _('已下发') : _('未下发')),
			cellRow(_('临时切换'), (st && st.override)
				? _('仅走线路') + ' ' + String(st.override)
				: _('无（按策略与负载均衡调度）'))
		]));

		nodes.push(E('div', { 'class': 'sw-actions' }, [
			E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function(ev) {
					return self.run(callReconfigure(), _('已重新下发配置（临时切换也已清除）'));
				}
			}, [ _('重新下发配置') ]),
			E('button', {
				'class': 'cbi-button cbi-button-reset',
				'click': function(ev) {
					return self.run(callFlushAll(), _('已清理全部线路的会话'));
				}
			}, [ _('清空全部会话') ]),
			E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function(ev) {
					return self.refreshStatus();
				}
			}, [ _('立即刷新') ])
		]));

		nodes.push(E('div', { 'class': 'cbi-section-descr' }, [
			_('提示：一键切换只对当前运行期有效，重新下发或重启后自动清除。')
		]));

		replaceChildren(this.summaryNode, nodes);
	},

	

	/* -------------------------------------------------------------- */

	updateCards: function() {
		if (!this.cardsNode)
			return;

		var st = this.state || {};
		var ifaces = st.ifaces || {};
		var sections = uci.sections('smartwan', 'interface');
		var nodes = [];

		for (var i = 0; i < sections.length; i++) {
			var section = sections[i];
			var name = section['.name'];

			nodes.push(this.renderCard(name, section, ifaces[name] || null));
		}

		if (!nodes.length)
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('还没有配置任何线路，请先在「网络 → SmartWan → 线路」中添加。')
			]));

		replaceChildren(this.cardsNode, nodes);
	},

	

	computeRates: function(name, info) {
		if (!info)
			return null;

		var rx = num(info.rx_bytes);
		var tx = num(info.tx_bytes);
		var now = Date.now();
		var prev = this.samples[name];
		var rates = null;

		if (prev && (now - prev.t) > 500) {
			var dt = (now - prev.t) / 1000;
			var drx = rx - prev.rx;
			var dtx = tx - prev.tx;

			rates = {
				rx: (drx >= 0) ? (drx / dt) : 0,
				tx: (dtx >= 0) ? (dtx / dt) : 0
			};
		}

		this.samples[name] = { rx: rx, tx: tx, t: now };

		return rates;
	},

	

	renderCard: function(name, section, info) {
		var self = this;
		var st = this.state || {};
		var cfgEnabled = section.enabled !== '0';
		var state = info ? info.state : (cfgEnabled ? null : 'disabled');
		var title = section.label ? (String(section.label) + ' (' + name + ')') : name;
		var rates = this.computeRates(name, info);
		var weight = (info && info.weight != null) ? info.weight : (section.weight || '1');
		var standby = (info && info.standby != null) ? !!info.standby : (section.standby === '1');
		var scheduled = info ? !!info.scheduled : null;
		var managed = info ? !!info.managed : null;
		var dev = (info && info.dev) ? info.dev : '—';
		var src = (info && info.src4) ? info.src4 : '—';
		var gw = (info && info.gw4) ? info.gw4 : '—';
		var counters = (st.counters && st.counters[name]) || null;

		var scheduleRow = '—';

		if (scheduled != null)
			scheduleRow = scheduled ? _('参与调度') : _('不参与调度');

		if (managed != null)
			scheduleRow += ' / ' + (managed ? _('已托管') : _('未托管'));

		var weightText = String(weight) + (standby ? ' ' + _('（备用）') : '');

		if (counters != null && typeof(counters) == 'number')
			weightText += ' / ' + _('策略命中') + ' ' + String(counters);

		var rows = [
			cellRow(_('状态'), E('span', { 'class': stateClass(state) }, [ stateText(state) ])),
			cellRow(_('下行速率'), fmtSpeed(rates ? rates.rx : null)),
			cellRow(_('上行速率'), fmtSpeed(rates ? rates.tx : null)),
			cellRow(_('累计流量'), _('接收') + ' ' + fmtBytes(info ? info.rx_bytes : 0) +
				' / ' + _('发送') + ' ' + fmtBytes(info ? info.tx_bytes : 0)),
			cellRow(_('延迟'), latencyText(info)),
			cellRow(_('丢包'), lossText(info)),
			cellRow(_('探测'), probesText(info)),
			cellRow(_('权重'), weightText),
			cellRow(_('调度'), scheduleRow),
			cellRow(_('出口'), dev + ' / ' + _('源地址') + ' ' + src + ' / ' + _('网关') + ' ' + gw)
		];

		var actions = [
			E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function(ev) {
					return self.run(callSwitch(name), _('已临时切换到线路') + ' ' + title);
				}
			}, [ _('切换到该线路') ]),
			E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function(ev) {
					return self.handleProbe(ev, name, title);
				}
			}, [ _('立即探测') ]),
			E('button', {
				'class': 'cbi-button cbi-button-reset',
				'click': function(ev) {
					return self.run(callFlush(name), _('已清理该线路的会话'));
				}
			}, [ _('清空会话') ])
		];

		if (st.override && st.override === name) {
			actions.push(E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) {
					return self.run(callReconfigure(), _('已恢复自动调度'));
				}
			}, [ _('恢复自动调度') ]));
		}

		return E('div', { 'class': 'cbi-section sw-card' }, [
			E('h4', { 'class': 'sw-card-title' }, [ title ]),
			E('table', { 'class': 'table' }, rows),
			E('div', { 'class': 'sw-actions' }, actions)
		]);
	},

	

	/* -------------------------------------------------------------- */

	refreshStatus: function() {
		var self = this;

		return safe(callStatus(), null).then(function(res) {
			self.state = res;
			self.updateSummary();
			self.updateCards();
			/* 明细表的「实际走的线路」来自 conntrack，需要随轮询一起刷新 */
			self.updateProxyRoutes();
		});
	},

	

	/* -------------------------------------------------------------- */
	/* 版本与在线更新                                                  */
	/* -------------------------------------------------------------- */

	updateVersionView: function() {
		var self = this;
		var v = this.ver || {};
		var st = v.update || null;
		var nodes = [];

		var version = (v.version != null && String(v.version).length) ? String(v.version) : '—';
		var uiVer = (v.ui_version != null && String(v.ui_version).length) ? String(v.ui_version) : '—';
		var running = (v.running === true);
		var busy = (st && st.busy === true);
		var available = (st && st.available === true);
		var latest = (st && st.latest) ? String(st.latest) : '—';
		var phase = (st && st.phase) ? String(st.phase) : null;

		nodes.push(E('table', { 'class': 'table' }, [
			cellRow(_('当前版本'), version),
			cellRow(_('界面版本'), uiVer),
			cellRow(_('运行状态'), running
				? _('运行中') + ((v.uptime != null) ? '（' + fmtDuration(v.uptime) + '）' : '')
				: _('未运行')),
			cellRow(_('最新版本'), latest)
		]));

		// 两个包分开打包，可能出现「内核已升级、LUCI 包没升」的半更新状态：
		// 界面读的是新接口、后端还是旧的（或反之），症状很难猜，这里直接点名。
		if (uiVer !== '—' && version !== '—' && uiVer !== version) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('界面与内核版本不一致，建议用同一个版本的安装包重新安装')
			]));
		}

		if (busy) {
			var phaseText = {
				checking: _('正在检查更新…'),
				downloading: _('正在下载…'),
				verifying: _('正在校验 SHA256…'),
				installing: _('正在安装…')
			}[phase] || _('正在处理…');

			nodes.push(E('div', { 'class': 'alert-message warning' }, [ phaseText ]));
		}
		else if (st && st.error) {
			nodes.push(E('div', { 'class': 'alert-message danger' }, [
				_('更新失败：') + String(st.error)
			]));
		}
		else if (st && st.installed === true) {
			nodes.push(E('div', { 'class': 'alert-message success' }, [
				_('更新完成，插件已升级到最新版本。')
			]));
		}
		else if (available) {
			nodes.push(E('div', { 'class': 'alert-message success' }, [
				_('发现新版本') + ' ' + latest + _('，可以一键安装（自动下载、校验 SHA256、安装并重下发）。')
			]));
		}
		else if (st && st.checked === true) {
			nodes.push(E('div', { 'class': 'alert-message info' }, [
				_('已是最新版本。')
			]));
		}
		else if (!st) {
			/*
			 * 从没检查过（update == null）时，界面上只有两个灰按钮，
			 * 用户根本看不出「到底有没有新版本」。这里说明一句并自动查一次。
			 */
			nodes.push(E('div', { 'class': 'alert-message info' }, [
				_('尚未检查更新，正在自动检查最新版本…')
			]));

			if (!this.autoChecked) {
				this.autoChecked = true;

				window.setTimeout(function() {
					self.handleCheckUpdate(null);
				}, 600);
			}
		}

		this.checkBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-action',
			'disabled': busy ? true : undefined,
			'click': function(ev) {
				return self.handleCheckUpdate(ev);
			}
		}, [ busy && phase === 'checking' ? _('正在检查…') : _('检查更新') ]);

		this.installBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'disabled': (!available || busy) ? true : undefined,
			'click': function(ev) {
				return self.handleInstallUpdate(ev);
			}
		}, [ _('一键安装新版本') ]);

		nodes.push(E('div', { 'class': 'sw-actions' }, [
			this.checkBtn,
			this.installBtn,
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-neutral',
				'click': function(ev) {
					return self.refreshVersion();
				}
			}, [ _('刷新版本信息') ])
		]));

		nodes.push(E('div', { 'class': 'cbi-section-descr' }, [
			_('更新从本项目的 GitHub Release 获取，只安装与本机架构匹配的包，并强制校验 SHA256SUMS.txt；安装过程中页面会自动刷新。')
		]));

		replaceChildren(this.versionNode, nodes);

		/* 把版本号同步到标题徽章（有新版时标成橙色提示） */
		if (this.titleBadge) {
			var badgeText = 'v' + (version !== '—' ? version : '?');
			var badgeTitle = _('当前版本') + ' ' + version;

			if (available) {
				badgeText += ' ↑ ' + latest;
				badgeTitle += _('，有新版本可用') + '：' + latest;
			}

			replaceChildren(this.titleBadge, [
				E('span', {
					'class': 'sw-ver-badge-inner' + (available ? ' sw-ver-badge-new' : ''),
					'style': 'display:inline-block;font-size:70%;font-weight:600;padding:1px 8px;border-radius:10px;'
						+ 'vertical-align:middle;letter-spacing:0;'
						+ (available
							? 'background:#ff9800;color:#1a1a1a;'
							: 'background:rgba(128,128,128,.22);color:inherit;opacity:.85;border:1px solid rgba(128,128,128,.35);'),
					'title': badgeTitle
				}, [ badgeText ])
			]);
		}

		/* 更新进行中就轮询 update_status，直到 busy=false */
		if (busy)
			this.startUpdatePoll();
		else
			this.stopUpdatePoll();
	},

	/* -------------------------------------------------------------- */
	/* 代理出站选路明细（数据来自 status.proxy_routes，conntrack 反查实际线路） */
	/* -------------------------------------------------------------- */

	updateProxyRoutes: function() {
		if (!this.proxyRoutesNode)
			return;

		var list = (this.state && Array.isArray(this.state.proxy_routes)) ? this.state.proxy_routes : [];
		var nodes = [];

		if (!list.length) {
			nodes.push(E('div', { 'class': 'cbi-value-description' }, [
				_('暂无数据：可能没有代理内核在跑，或还没有到代理服务器的连接。')
			]));

			replaceChildren(this.proxyRoutesNode, nodes);
			return;
		}

		/* 有会话的排前面，其次是有策略的 */
		var rows = list.slice().sort(function(a, b) {
			var sa = (a && a.sessions) || 0, sb = (b && b.sessions) || 0;

			if (sa != sb)
				return sb - sa;

			return (a.planned ? 0 : 1) - (b.planned ? 0 : 1);
		});

		var thead = E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('目标') ]),
			E('th', { 'class': 'th' }, [ _('地址族') ]),
			E('th', { 'class': 'th' }, [ _('策略要求') ]),
			E('th', { 'class': 'th' }, [ _('实际走的线路') ]),
			E('th', { 'class': 'th' }, [ _('协议:端口') ]),
			E('th', { 'class': 'th' }, [ _('会话数') ]),
			E('th', { 'class': 'th' }, [ _('状态') ])
		]);

		var body = [];

		for (var i = 0; i < rows.length; i++) {
			var r = rows[i] || {};
			var planned = r.planned || null;

			/* 策略要求 */
			var planTxt = _('兜底（proxy_line）');

			if (planned)
				planTxt = (planned.label || planned.line || '?') + ' (table ' + planned.table + ')';

			/* 实际线路 */
			var actParts = [];

			for (var j = 0; j < (r.actual || []).length; j++) {
				var a = r.actual[j];
				actParts.push((a.label || a.line || a.src) + ' ×' + a.sessions);
			}

			var actTxt = actParts.length ? actParts.join(' + ') : '—';

			/* 协议:端口 */
			var protoParts = [];

			for (var pp in (r.protos || {}))
				protoParts.push(pp + ' ×' + r.protos[pp]);

			var protoTxt = protoParts.length ? protoParts.join(', ') : '—';

			/* 状态标记 */
			var statusEl;

			if (r.match === true)
				statusEl = E('span', { 'style': 'color:#2e7d32;font-weight:600;' }, [ '✓ ' + _('一致') ]);
			else if (r.match === false)
				statusEl = E('span', { 'style': 'color:#c62828;font-weight:600;' }, [ '⚠ ' + _('被绕过') ]);
			else
				statusEl = E('span', { 'style': 'opacity:.6;' }, [ '—' ]);

			var rowStyle = (r.match === false) ? 'background:rgba(198,40,40,.10);' : '';

			body.push(E('tr', { 'class': 'tr', 'style': rowStyle }, [
				E('td', { 'class': 'td' }, [ E('code', {}, [ String(r.dst || '?') ]) ]),
				E('td', { 'class': 'td' }, [ String(r.fam || '') ]),
				E('td', { 'class': 'td' }, [ planTxt ]),
				E('td', { 'class': 'td' }, [ actTxt ]),
				E('td', { 'class': 'td' }, [ protoTxt ]),
				E('td', { 'class': 'td' }, [ String(r.sessions || 0) ]),
				E('td', { 'class': 'td' }, [ statusEl ])
			]));
		}

		nodes.push(E('table', { 'class': 'table' }, [ thead ].concat(body)));

		replaceChildren(this.proxyRoutesNode, nodes);
	},

	startUpdatePoll: function() {
		var self = this;

		if (this.updatePoll != null || typeof(poll.add) !== 'function')
			return;

		this.updatePoll = poll.add(function() {
			return safe(callUpdateStatus(), null).then(function(res) {
				if (res) {
					self.ver = {
						version: res.version,
						running: true,
						uptime: (self.ver && self.ver.uptime),
						update: res.state
					};
					self.updateVersionView();
				}
			});
		}, 4);
	},

	stopUpdatePoll: function() {
		if (this.updatePoll != null && typeof(poll.remove) === 'function')
			poll.remove(this.updatePoll);

		this.updatePoll = null;
	},

	refreshVersion: function() {
		var self = this;

		return safe(callVersion(), null).then(function(res) {
			if (res) {
				self.ver = res;
				self.updateVersionView();
			}
		});
	},

	/* -------------------------------------------------------------- */
	/* 运行依赖                                                        */
	/* -------------------------------------------------------------- */

	updateDepsView: function() {
		var self = this;
		var d = this.deps || {};
		var list = (d.deps && d.deps.length) ? d.deps : [];
		var missing = (d.missing && d.missing.length) ? d.missing : [];
		var inst = d.install || null;
		var installing = (d.installing === true) || (inst && inst.busy === true);
		var nodes = [];
		var rows = [];

		for (var i = 0; i < list.length; i++) {
			var it = list[i] || {};

			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'width': '33%' }, [ String(it.name || '') ]),
				E('td', { 'class': 'td' }, [
					it.ok === true
						? E('span', { 'class': 'ifacebadge' }, [ _('已安装') ])
						: E('span', { 'class': 'ifacebadge' }, [ _('缺失') ])
				]),
				E('td', { 'class': 'td' }, [
					(it.pkgs && it.pkgs.length) ? it.pkgs.join(' / ') : '—'
				])
			]));
		}

		if (rows.length)
			nodes.push(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('依赖项') ]),
					E('th', { 'class': 'th' }, [ _('状态') ]),
					E('th', { 'class': 'th' }, [ _('候选软件包') ])
				])
			].concat(rows)));

		if (installing) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				inst.phase === 'updating' ? _('正在更新软件源…') : _('正在安装缺失依赖…')
			]));
		}
		else if (inst && inst.phase === 'partial') {
			var bad = (inst.failed || []).map(function(f) {
				return (f && f.name) ? String(f.name) : '?';
			}).join('、');

			nodes.push(E('div', { 'class': 'alert-message danger' }, [
				_('部分依赖安装失败：') + bad + _('。请检查软件源或手动安装后重试。')
			]));
		}
		else if (inst && inst.phase === 'done' && !missing.length) {
			nodes.push(E('div', { 'class': 'alert-message success' }, [
				_('依赖已全部安装完成。')
			]));
		}

		if (missing.length) {
			var names = missing.map(function(m) {
				return (m && m.name) ? String(m.name) : '?';
			}).join('、');

			nodes.push(E('div', { 'class': 'alert-message danger' }, [
				_('缺少运行依赖：') + names + _('。请点下面的按钮一键安装（需要设备能联网）。')
			]));
		}
		else if (list.length) {
			nodes.push(E('div', { 'class': 'alert-message success' }, [
				_('运行依赖齐全。')
			]));
		}

		this.depsInstallBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'disabled': (installing || !missing.length) ? true : undefined,
			'click': function(ev) {
				return self.handleDepsInstall(ev);
			}
		}, [ installing ? _('正在安装…') : _('一键安装缺失依赖') ]);

		nodes.push(E('div', { 'class': 'sw-actions' }, [
			this.depsInstallBtn,
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-neutral',
				'click': function(ev) {
					return self.refreshDeps();
				}
			}, [ _('重新检查依赖') ])
		]));

		replaceChildren(this.depsNode, nodes);

		if (installing)
			this.startDepsPoll();
		else
			this.stopDepsPoll();
	},

	startDepsPoll: function() {
		var self = this;

		if (this.depsPoll != null || typeof(poll.add) !== 'function')
			return;

		this.depsPoll = poll.add(function() {
			return safe(callDepsStatus(), null).then(function(res) {
				if (res) {
					self.deps = res;
					self.updateDepsView();
				}
			});
		}, 4);
	},

	stopDepsPoll: function() {
		if (this.depsPoll != null && typeof(poll.remove) === 'function')
			poll.remove(this.depsPoll);

		this.depsPoll = null;
	},

	refreshDeps: function() {
		var self = this;

		return safe(callDepsStatus(), null).then(function(res) {
			if (res) {
				self.deps = res;
				self.updateDepsView();
			}
		});
	},

	handleDepsInstall: function(ev) {
		var self = this;
		var missing = (this.deps && this.deps.missing) || [];
		var names = missing.map(function(m) {
			return (m && m.name) ? String(m.name) : '?';
		}).join('、');

		if (!window.confirm(_('确定要安装以下缺失依赖吗？') + ' ' + names))
			return Promise.resolve();

		return Promise.resolve(callDepsInstall()).then(function(res) {
			if (res && res.ok === true) {
				self.notify(_('已开始安装缺失依赖…'), 'info');
				return self.refreshDeps();
			}

			var errors = (res && res.errors) || [];

			self.notify(_('依赖安装失败：') +
				(errors.length ? errors.join('；') : _('未知原因')), 'danger');

			return self.refreshDeps();
		}).catch(function(err) {
			self.notify(_('依赖安装失败：') + errText(err), 'danger');
			return self.refreshDeps();
		});
	},

	handleCheckUpdate: function(ev) {
		var self = this;

		return Promise.resolve(callUpdateCheck()).then(function(res) {
			if (res && res.ok === true) {
				self.notify(_('正在后台检查更新…'), 'info');
				/* 等后台脚本写完状态文件再刷新，避免读到旧状态 */
				return new Promise(function(resolve) {
					window.setTimeout(resolve, 2500);
				}).then(function() {
					return self.refreshVersion();
				});
			}

			var errors = (res && res.errors) || [];

			self.notify(_('检查更新失败：') +
				(errors.length ? errors.join('；') : _('未知原因')), 'danger');

			return null;
		}).catch(function(err) {
			self.notify(_('检查更新失败：') + errText(err), 'danger');
		});
	},

	handleInstallUpdate: function(ev) {
		var self = this;
		var st = (this.ver && this.ver.update) || null;
		var latest = (st && st.latest) ? String(st.latest) : _('新版本');

		if (!window.confirm(_('确定要安装') + ' ' + latest + _(' 吗？安装过程中服务会重启，页面稍后会自动刷新。')))
			return Promise.resolve();

		return Promise.resolve(callUpdateDo()).then(function(res) {
			if (res && res.ok === true) {
				self.notify(_('已开始安装更新，完成后页面会自动刷新…'), 'info');
				return new Promise(function(resolve) {
					window.setTimeout(resolve, 3000);
				}).then(function() {
					return self.refreshVersion();
				});
			}

			var errors = (res && res.errors) || [];

			self.notify(_('安装失败：') +
				(errors.length ? errors.join('；') : _('未知原因')), 'danger');

			return null;
		}).catch(function(err) {
			self.notify(_('安装失败：') + errText(err), 'danger');
		});
	},

	/* -------------------------------------------------------------- */
	/* 操作                                                            */
	/* -------------------------------------------------------------- */

	notify: function(msg, type) {
		ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
	},


	flash: function(msg, type, autoReload) {
		var isErr = (type === 'danger' || type === 'error');

		ui.showModal(isErr ? _('操作失败') : _('操作成功'), [
			E('div', { 'class': 'alert-message ' + (type || 'info') }, [ msg ]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'cbi-button', 'click': ui.hideModal }, [ _('关闭') ])
			])
		]);

		if (autoReload)
			window.setTimeout(function() { window.location.reload(); }, 1200);
	},
	flash: function(msg, type, autoReload) {
		var isErr = (type === 'danger' || type === 'error');

		ui.showModal(isErr ? _('操作失败') : _('操作成功'), [
			E('div', { 'class': 'alert-message ' + (type || 'info') }, [ msg ]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'cbi-button', 'click': ui.hideModal }, [ _('关闭') ])
			])
		]);

		if (autoReload)
			window.setTimeout(function() { window.location.reload(); }, 1200);
	},

	run: function(promise, okMsg) {
		var self = this;

		return Promise.resolve(promise).then(function() {
			self.notify(okMsg, 'info');
			return self.refreshStatus();
		}).catch(function(err) {
			self.notify(_('操作失败：') + errText(err), 'danger');
		});
	},

	handleProbe: function(ev, name, title) {
		var self = this;

		return callProbe(name).then(function(res) {
			var results = (res && res.results) || [];
			var rows = [];

			for (var i = 0; i < results.length; i++) {
				var p = results[i] || {};

				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ String(p.target || '?') ]),
					E('td', { 'class': 'td' }, [ p.ok ? _('通') : _('不通') ]),
					E('td', { 'class': 'td' }, [ (p.rtt_avg != null) ? String(p.rtt_avg) + ' ms' : '—' ]),
					E('td', { 'class': 'td' }, [ (p.loss != null) ? String(p.loss) + ' %' : '—' ])
				]));
			}

			var body = [
				E('p', {}, [ _('线路') + ' ' + (title || name) ])
			];

			if (rows.length) {
				body.push(E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr' }, [
						E('th', { 'class': 'th' }, [ _('探测目标') ]),
						E('th', { 'class': 'th' }, [ _('结果') ]),
						E('th', { 'class': 'th' }, [ _('平均延迟') ]),
						E('th', { 'class': 'th' }, [ _('丢包') ])
					])
				].concat(rows)));
			}
			else {
				body.push(E('pre', {}, [ JSON.stringify(res, null, 2) ]));
			}

			body.push(E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('关闭') ])
			]));

			ui.showModal(_('线路探测结果'), body);
		}).catch(function(err) {
			self.notify(_('探测失败：') + errText(err), 'danger');
		});
	},

	/* -------------------------------------------------------------- */
	/* 表单保存（全局设置）                                            */
	/* -------------------------------------------------------------- */

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return this.map.save().then(function() {
			return uci.save();
		}).then(function() {
			self.notify(_('配置已保存，点击「保存并应用」后重新下发'), 'info');
			return self.refreshStatus();
		}).catch(function(err) {
			self.notify(_('保存失败：') + errText(err), 'danger');
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return this.map.save().then(function() {
			return uci.save();
		}).then(function() {
			return safeApply();
		}).then(function() {
			return callReconfigure().then(function() {
				return true;
			}).catch(function(err) {
				self.flash(_('配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok) {
				self.flash(_('配置已保存并重新下发'), 'info', true);

				if (typeof(poll.start) == 'function')
					poll.start();
			}

			return self.refreshStatus();
		}).catch(function(err) {
			self.flash(_('保存或应用失败：') + errText(err), 'danger');
		});
	},

	handleReset: function(ev) {
		if (this.map)
			return this.map.reset();

		return Promise.resolve();
	}
});
