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
 * smartwan 线路页：编辑 uci /etc/config/smartwan 中的 config interface 段
 *
 * 段名（.name）即线路逻辑名，用于策略 target 引用；它同时决定线路索引，
 * 索引又决定 fwmark 与路由表号（见 docs/design.md 第 2 节）。
 * 因此“新增线路”时会先要求输入合法逻辑名，再打开该行的详细参数弹窗。
 *
 * v2 追加（docs/design-v2.md 第 2.2 / 6 节）：
 *   - uci interface.operator（auto/telecom/unicom/mobile/cernet/other）手动覆盖运营商；
 *   - 只读列：识别到的运营商、公网 IP、mark、表号（mark/表号由 uci 顺序推导）；
 *   - 「从 /etc/config/network 导入未纳管接口」按钮（只读 network，不改它）。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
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
	return Promise.resolve(promise).then(function(res) {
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

function hexToNum(v, dflt) {
	var s = String((v == null) ? '' : v).replace(/^\s+|\s+$/g, '');

	if (!s)
		return dflt;

	var n = /^0x/i.test(s) ? parseInt(s, 16) : Number(s);

	return isNaN(n) ? dflt : n;
}

/* 线路索引 = 该 config interface 在 uci 中的出现顺序（design.md 第 2 节），mark/表号都由它推导 */
function ifaceIndex(name) {
	var idx = 0;
	var found = null;

	uci.sections('smartwan', 'interface', function(section, sectionName) {
		if (sectionName === name && found == null)
			found = idx;

		idx++;
	});

	return (found == null) ? 0 : found;
}

function lineMark(name) {
	var base = hexToNum(uci.get('smartwan', 'settings', 'mark'), 0x10000);

	return '0x' + (base + ifaceIndex(name) * 0x1000).toString(16);
}

function lineTable(name) {
	var start = hexToNum(uci.get('smartwan', 'settings', 'table_start'), 100);

	return String(start + ifaceIndex(name));
}

function operatorLabel(id) {
	switch (String(id)) {
	case 'telecom':
		return _('电信');

	case 'unicom':
		return _('联通');

	case 'mobile':
		return _('移动');

	case 'cernet':
		return _('教育网');

	case 'other':
		return _('其他');

	case 'auto':
		return _('自动识别');
	}

	return String(id);
}

/* 运营商识别方式说明（IPv4 走本线路实测 ipip，IPv6 仍用 GEO 库） */
function operatorSourceTitle(info) {
	var src = info ? String(info.operator_source == null ? '' : info.operator_source) : '';

	if (src === 'ipip')
		return _('走本线路访问 myip.ipip.net 实测得到的出口运营商；IPv6 线路仍用 GEO 库');

	if (src === 'geo')
		return _('由 GEO 库按线路公网 IP 做最长前缀匹配得到；手动指定优先');

	if (src === 'manual')
		return _('手动指定，不做自动识别');

	return _('IPv4 线路走本线路实测 myip.ipip.net，IPv6 线路查 GEO 库；手动指定优先');
}

/* 手动指定优先；否则显示守护进程识别到的运营商 */
function operatorText(name, info) {
	var cfg = uci.get('smartwan', name, 'operator');
	var manual = (cfg && String(cfg) !== 'auto') ? String(cfg) : '';
	var detected = '';
	var parts = [];

	if (info) {
		if (info.operator != null && info.operator !== '')
			detected = String(info.operator);
		else if (info.operator_detected != null)
			detected = String(info.operator_detected);
	}

	if (manual)
		parts.push(_('手动') + ': ' + operatorLabel(manual));

	if (detected && detected !== 'auto' && detected !== 'unknown')
		parts.push(_('识别') + ': ' + operatorLabel(detected));
	else if (info && info.operator_cgnat)
		parts.push(_('未识别（实测失败，GEO 库里也没有该地址段）'));

	if (!parts.length)
		return _('未识别');

	return parts.join(' / ');
}

/* 线路在线状态（来自 status.ifaces[name].state，由 health.uc 探测后给出） */
function stateLabel(state) {
	switch (String(state == null ? '' : state)) {
	case 'online':
		return _('在线');

	case 'degraded':
		return _('降级（质量差）');

	case 'connecting':
		return _('连通中');

	case 'disconnecting':
		return _('断开中');

	case 'offline':
		return _('离线');

	case 'disabled':
		return _('未启用/无路由');

	default:
		return _('未知');
	}
}

function stateBadge(info, cfgEnabled) {
	var st = info ? info.state : (cfgEnabled ? null : 'disabled');

	return E('span', {
		'class': 'sw-state sw-state-' + String(st == null ? 'unknown' : st),
		'style': 'display:inline-block;padding:1px 8px;border-radius:10px;font-size:90%;'
		       + (st === 'online' ? 'background:#2e7d32;color:#fff;'
		        : st === 'disabled' ? 'background:#9e9e9e;color:#fff;'
		        : st === 'degraded' ? 'background:#ef6c00;color:#fff;'
		        : st === 'offline' ? 'background:#c62828;color:#fff;'
		        : 'background:#607d8b;color:#fff;')
	}, [ stateLabel(st) ]);
}

/* 延迟/丢包：健康检测真正跑起来后才有值，null 说明还没探测到 */
function latencyText(info) {
	if (!info || info.latency == null)
		return '—';

	return String(Math.round(Number(info.latency) * 10) / 10) + ' ms';
}

function lossText(info) {
	if (!info || info.loss == null)
		return '—';

	return String(info.loss) + ' %';
}

function publicIpText(info) {
	var parts = [];

	if (!info)
		return '—';

	var fam = String(info.family == null ? 'both' : info.family);

	/*
	 * 只显示该线路真正使用的地址族：IPv4 线路不该带出接口上的 fe80:: 链路本地地址。
	 * IPv4 优先显示「走本线路实测到的出口公网 IP」——CGNAT 线路的接口地址是运营商
	 * 大内网地址，只有实测值才是用户真正需要看到的公网 IP。
	 */
	if (fam !== 'ipv6') {
		var measured = info.operator_ipip_ip ? String(info.operator_ipip_ip) : '';

		if (measured)
			parts.push(measured + ' ' + _('（实测出口）'));

		if (info.src4 && String(info.src4) !== measured) {
			var suffix = '';

			if (info.src4_cgnat)
				suffix = ' ' + _('（运营商大内网）');
			else if (info.src4_public === false)
				suffix = ' ' + _('（内网地址）');

			parts.push(String(info.src4) + suffix);
		}
	}

	if (fam !== 'ipv4' && info.src6)
		parts.push(String(info.src6));

	return parts.length ? parts.join(' / ') : '—';
}

return view.extend({
	load: function() {
		loadCSS();

		/* network / firewall 只读：
		 *   network  → 候选接口列表（netifd 接口名）
		 *   firewall → 判断哪些接口属于「外网区域」（比按名字猜 wan* 准确得多） */
		return Promise.all([
			uci.load('smartwan'),
			uci.load('network'),
			uci.load('firewall'),
			safe(callStatus(), null)
		]);
	},

	render: function(data) {
		var m, s, o;
		var self = this;

		this.state = (data && data[3]) || null;

		m = new form.Map('smartwan', _('线路'),
			_('每条线路对应一个 /etc/config/network 中的接口。段名即线路逻辑名（字母、数字、下划线，最长 15 字符），策略路由通过它引用线路；行的先后顺序决定线路索引，索引决定 fwmark 与路由表号。'));

		s = m.section(form.GridSection, 'interface', _('线路列表'),
			_('点击行首的按钮可以调整顺序；调整后请重新下发。'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.addbtntitle = _('添加线路');
		s.max_cols = 10;
		s.sectiontitle = function(section_id) {
			var label = uci.get('smartwan', section_id, 'label');

			if (label)
				return '%s (%s)'.format(label, section_id);

			return section_id;
		};

		this.map = m;

		/* 新增线路：段名必须由用户指定，保证策略 target 可读、可引用 */
		s.handleAdd = function(ev) {
			var grid = this;
			var input = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'placeholder': 'wan3',
				'maxlength': '15'
			});
			var netInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'placeholder': 'wan3',
				'maxlength': '15'
			});
			var errorNode = E('div', { 'class': 'alert-message warning', 'style': 'display:none' }, []);

			function showError(msg) {
				errorNode.style.display = '';
				errorNode.textContent = msg;
			}

			function doAdd(ev2) {
				var name = String(input.value || '').replace(/^\s+|\s+$/g, '');
				var network = String(netInput.value || '').replace(/^\s+|\s+$/g, '');

				if (!/^[A-Za-z0-9_]{1,15}$/.test(name)) {
					showError(_('线路名只能包含字母、数字和下划线，长度 1-15'));
					return;
				}

				if (uci.get('smartwan', name) != null) {
					showError(_('该线路名已存在'));
					return;
				}

				/* 未填网络接口时默认与线路名一致，避免新线路因 network 为空而永远拿不到 IP / 运营商 */
				if (!network)
					network = name;

				uci.add('smartwan', 'interface', name);
				uci.set('smartwan', name, 'enabled', '1');
				uci.set('smartwan', name, 'network', network);
				uci.set('smartwan', name, 'track_method', 'tcp');
				uci.set('smartwan', name, 'track_port', '443');
				uci.set('smartwan', name, 'track', ['baidu.com', '163.com']);

				ui.hideModal();

				return self.refreshStatus();
			}

			ui.showModal(_('添加线路'), [
				E('p', {}, [ _('输入线路逻辑名，例如 wan3。它应当与网络接口名一致，便于阅读。') ]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('线路名') ]),
					E('div', { 'class': 'cbi-value-field' }, [ input ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('网络接口') ]),
					E('div', { 'class': 'cbi-value-field' }, [ netInput ])
				]),
				E('p', { 'class': 'cbi-value-description' }, [
					_('对应 /etc/config/network 中的接口名；留空则与线路名相同。添加后点击「保存并应用」下发。')
				]),
				errorNode,
				E('div', { 'class': 'right' }, [
					E('button', {
						'type': 'button',
						'class': 'cbi-button',
						'click': ui.hideModal
					}, [ _('取消') ]),
					' ',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-positive',
						'click': doAdd
					}, [ _('添加') ])
				])
			]);
		};

		/* ---- 基本 ---- */

		o = s.option(form.Value, 'label', _('线路备注'));
		o.modalonly = false;
		o.editable = true;
		o.placeholder = _('例如：联通500M');

		o = s.option(form.Value, 'network', _('网络接口'));
		o.modalonly = false;
		o.editable = true;
		o.rmempty = false;
		o.placeholder = 'wan';
		o.description = _('对应 /etc/config/network 中的接口名，例如 wan、wan2、pppoe_wan2');

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.modalonly = false;
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.ListValue, 'family', _('地址族'));
		o.modalonly = false;
		o.editable = true;
		o.value('both', _('IPv4 与 IPv6'));
		o.value('ipv4', _('仅 IPv4'));
		o.value('ipv6', _('仅 IPv6'));
		o.default = 'both';
		o.rmempty = false;

		o = s.option(form.Value, 'weight', _('权重'));
		o.modalonly = false;
		o.editable = true;
		o.datatype = 'range(1,100)';
		o.default = '1';
		o.rmempty = false;
		o.description = _('加权随机调度的比重，1-100');

		o = s.option(form.Flag, 'standby', _('备用线路'));
		o.modalonly = false;
		o.editable = true;
		o.description = _('仅当所有非备用线路都不可用时才参与调度');

		/* ---- v2 只读列（识别结果 / 公网 IP / mark / 表号） ---- */

		/* 在线状态：由 health.uc 的探测状态机给出（此前线路列表完全没有状态列，
		   只能去总览页猜，健康检测到底跑没跑也无从判断） */
		o = s.option(form.DummyValue, '_state', _('状态'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var info = (self.state && self.state.ifaces) ? self.state.ifaces[section_id] : null;
			var en = uci.get('smartwan', section_id, 'enabled');
			var cfgEnabled = !(en === '0' || en === false || en === 'false' || en === 'no' || en === 'off');

			return stateBadge(info, cfgEnabled);
		};

		o = s.option(form.DummyValue, '_quality', _('延迟 / 丢包'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var info = (self.state && self.state.ifaces) ? self.state.ifaces[section_id] : null;

			if (!info)
				return E('span', {}, [ '—' ]);

			if (!info.managed)
				return E('span', { 'title': _('没有探测目标时不需要探测，状态按在线处理') }, [ '— ' + _('（未探测）') ]);

			return E('code', { 'title': _('探测器每秒/每轮结果：延迟取成功目标的平均值，丢包按发包数计算') }, [
				latencyText(info) + ' / ' + lossText(info)
			]);
		};

		o = s.option(form.DummyValue, '_conns', _('会话数'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var info = (self.state && self.state.ifaces) ? self.state.ifaces[section_id] : null;

			if (!info || info.conns == null)
				return E('span', {}, [ '—' ]);

			return E('code', {
				'title': _('该线路 mark 上当前的 conntrack 会话条数（每 10 秒统计一次）')
			}, [ String(info.conns) ]);
		};

		o = s.option(form.DummyValue, '_operator', _('运营商'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var info = (self.state && self.state.ifaces) ? self.state.ifaces[section_id] : null;

			return E('span', { 'title': operatorSourceTitle(info) }, [
				operatorText(section_id, info)
			]);
		};

		o = s.option(form.DummyValue, '_public_ip', _('公网 IP'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var info = (self.state && self.state.ifaces) ? self.state.ifaces[section_id] : null;

			return E('code', { 'title': _('优先显示走本线路实测到的出口公网 IP；括号里是接口自身的地址') }, [
				publicIpText(info)
			]);
		};

		o = s.option(form.DummyValue, '_mark', _('mark'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			return E('code', {}, [ lineMark(section_id) ]);
		};

		o = s.option(form.DummyValue, '_table', _('表号'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			return E('code', {}, [ lineTable(section_id) ]);
		};

		o = s.option(form.ListValue, 'operator', _('运营商（手动指定）'),
			_('auto 表示自动识别：IPv4 线路走本线路访问 myip.ipip.net 实测，IPv6 线路查 GEO 库；手动指定会覆盖识别结果，用于识别错误或特殊线路。'));
		o.modalonly = true;
		o.value('auto', _('自动识别'));
		o.value('telecom', _('电信'));
		o.value('unicom', _('联通'));
		o.value('mobile', _('移动'));
		o.value('cernet', _('教育网'));
		o.value('other', _('其他'));
		o.default = 'auto';
		o.rmempty = false;

		/* ---- 探测 ---- */

		o = s.option(form.DynamicList, 'track', _('探测目标'));
		o.modalonly = true;
		o.placeholder = 'baidu.com';
		o.description = _('可填 IP 或域名，留空表示不探测（视为常在线）。域名探测目标会自动加入自建解析列表');

		o = s.option(form.ListValue, 'track_method', _('探测方式'));
		o.modalonly = true;
		o.value('tcp', _('TCP 连接（推荐）'));
		o.value('icmp', _('ICMP（ping）'));
		o.value('dns', _('DNS 查询'));
		o.default = 'tcp';
		o.rmempty = false;

		o = s.option(form.Value, 'track_port', _('探测端口'));
		o.modalonly = true;
		o.datatype = 'range(1,65535)';
		o.default = '443';
		o.placeholder = '443';
		o.description = _('tcp 与 dns 方式使用的端口');
		o.depends('track_method', 'tcp');
		o.depends('track_method', 'dns');

		o = s.option(form.Value, 'interval', _('正常探测间隔（秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '10';
		o.placeholder = '10';

		o = s.option(form.Value, 'failure_interval', _('失败态探测间隔（秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '3';
		o.placeholder = '3';

		o = s.option(form.Value, 'recovery_interval', _('恢复中探测间隔（秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '5';
		o.placeholder = '5';

		o = s.option(form.Value, 'timeout', _('单次探测超时（秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '2';
		o.placeholder = '2';

		o = s.option(form.Value, 'count', _('每轮探测包数'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '1';
		o.placeholder = '1';

		o = s.option(form.Value, 'reliability', _('成功目标数阈值'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '1';
		o.placeholder = '1';
		o.description = _('至少多少个探测目标成功才算本轮可用');

		o = s.option(form.Value, 'down', _('连续失败下线阈值'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '3';
		o.placeholder = '3';

		o = s.option(form.Value, 'up', _('连续成功上线阈值'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '3';
		o.placeholder = '3';
		o.description = _('用于抖动抑制，数值越大越不容易来回切换');

		/* ---- 质量评分 ---- */

		o = s.option(form.Flag, 'quality_check', _('启用质量评分'));
		o.modalonly = true;
		o.description = _('启用后延迟或丢包超过阈值也会判定线路质量差');

		o = s.option(form.Value, 'latency_fail', _('延迟阈值-判为质量差（毫秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '300';
		o.placeholder = '300';
		o.depends('quality_check', '1');

		o = s.option(form.Value, 'latency_recover', _('延迟阈值-判为恢复（毫秒）'));
		o.modalonly = true;
		o.datatype = 'uinteger';
		o.default = '150';
		o.placeholder = '150';
		o.depends('quality_check', '1');

		o = s.option(form.Value, 'loss_fail', _('丢包阈值-判为质量差（%）'));
		o.modalonly = true;
		o.datatype = 'range(0,100)';
		o.default = '40';
		o.placeholder = '40';
		o.depends('quality_check', '1');

		o = s.option(form.Value, 'loss_recover', _('丢包阈值-判为恢复（%）'));
		o.modalonly = true;
		o.datatype = 'range(0,100)';
		o.default = '10';
		o.placeholder = '10';
		o.depends('quality_check', '1');

		/* ---- 会话 ---- */

		o = s.option(form.Flag, 'flush_conntrack', _('下线时清理会话'));
		o.modalonly = true;
		o.default = o.enabled;
		o.description = _('该线路判定为下线时，是否清理它的 conntrack 会话');

		/* 导入面板 + 线路表格（表格单独放在容器里，导入后可原地重绘） */
		return Promise.resolve(m.render()).then(function(gridNode) {
			self.gridHolder = E('div', {}, [ gridNode ]);

			var kids = [];

			/* 自动发现的线路排在最前面：它们已经在生效，只是还没写进配置 */
			var autoPanel = self.renderAutoPanel();

			if (autoPanel != null)
				kids.push(autoPanel);

			kids.push(self.renderImportPanel());
			kids.push(self.gridHolder);

			return E('div', {}, kids);
		});
	},

	/* --------------------------------------------------------------- */
	/* 从 /etc/config/network 导入未纳管接口                             */
	/* --------------------------------------------------------------- */

	/* 候选 = network 中还没有被任何线路段引用（network 选项不匹配）的接口 */
	/*
	 * firewall 里所有「非 lan」区域的接口名 → 区域名。
	 *
	 * 为什么用它判断外网接口：真实设备上防火墙的 wan 区域本来就列全了所有外网接口
	 * （network='wan' 'wan6' 'wan1' 'wan16'），远比按名字前缀猜测准确；
	 * 用户也可能把 4G / VPN 接口放进同一个区域。
	 */
	firewallWanNets: function() {
		var out = {};

		try {
			uci.sections('firewall', 'zone', function(sec) {
				var z = String(sec.name || '').toLowerCase();

				if (!z || z === 'lan' || z === 'loopback')
					return;

				var nets = sec.network;

				if (!Array.isArray(nets))
					nets = nets ? [ String(nets) ] : [];

				for (var i = 0; i < nets.length; i++) {
					var parts = String(nets[i]).split(/\s+/);

					for (var k = 0; k < parts.length; k++)
						if (parts[k])
							out[parts[k]] = z;
				}
			});
		}
		catch (e) { }

		return out;
	},

	networkCandidates: function() {
		var managed = {};
		var fw = this.firewallWanNets();
		var out = [];

		uci.sections('smartwan', 'interface', function(section) {
			if (section.network)
				managed[String(section.network)] = true;
		});

		uci.sections('network', 'interface', function(section, name) {
			if (!name || managed[name])
				return;

			var proto = String(section.proto || '');

			if (name === 'loopback' || proto === 'none')
				return;

			/* 看起来像 WAN 的接口默认勾选（lan 这类桥接接口默认不勾，避免误加） */
			var wanish = /^(wan|pppoe|wwan|modem|lte|5g|usb)/i.test(name) ||
				/^(pppoe|pppoe-wan|dhcp|dhcpv6|qmi|ncm|mbim|modemmanager|wwan|3g)$/i.test(proto);

			out.push({
				name: name,
				proto: proto,
				device: String(section.device || section.ifname || ''),
				label: String(section.label || ''),
				fw_zone: fw[name] || null,
				/* 在防火墙外网区域里 → 优先勾选（这是最可靠的判断） */
				wanish: (fw[name] != null) || wanish
			});
		});

		out.sort(function(a, b) {
			if (a.wanish !== b.wanish)
				return a.wanish ? -1 : 1;

			return a.name < b.name ? -1 : (a.name > b.name ? 1 : 0);
		});

		return out;
	},

	/* 把 network 接口名转成合法的线路逻辑名（[A-Za-z0-9_]{1,15}），并保证不重复 */
	logicalName: function(networkName, used) {
		var base = String(networkName).replace(/[^A-Za-z0-9_]/g, '_').substring(0, 15);
		var name, n = 2;

		if (!base || /^[0-9]/.test(base))
			base = 'wan' + base;

		name = base;

		while (used[name] || uci.get('smartwan', name) != null) {
			var suffix = String(n++);
			name = base.substring(0, Math.max(1, 15 - suffix.length)) + suffix;
		}

		used[name] = true;

		return name;
	},

	/*
	 * 自动发现的外网线路（model 层从防火墙「非 lan」区域读出来、还没写进配置的接口）。
	 * 它们已经参与调度（有 mark / table / 健康检测），但没有 config interface 段，
	 * 所以不会出现在下面的表格里 —— 这里单独列出来，并提供「固化」写入配置。
	 */
	renderAutoPanel: function() {
		var self = this;
		var st = this.state || {};
		var all = (st.ifaces || []);
		var list = [];

		/* status.ifaces 是对象（name → 详情），兼容成数组 */
		if (Array.isArray(all))
			list = all;
		else
			for (var k in all)
				if (all[k] && all[k].name)
					list.push(all[k]);

		var auto = list.filter(function(f) { return f && f.auto === true; });

		if (!auto.length)
			return null;

		var rows = auto.map(function(f) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ E('strong', {}, [ String(f.name || '?') ]) ]),
				E('td', { 'class': 'td' }, [ String(f.network || '-') ]),
				E('td', { 'class': 'td' }, [ String(f.family || '-') ]),
				E('td', { 'class': 'td' }, [ String(f.state || '-') ])
			]);
		});

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('自动发现的外网线路') ]),
			E('div', { 'class': 'cbi-section-descr' }, [
				_('以下接口出现在 OpenWrt 防火墙的「非 lan」区域里（如 wan 区域），但配置里还没有对应的线路段。'
				  + '插件已自动把它们纳入调度（标 auto，已在生效），点「固化到配置」会写入 /etc/config/smartwan，'
				  + '之后就能像普通线路一样在下方表格里编辑。')
			]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('逻辑名') ]),
					E('th', { 'class': 'th' }, [ _('network 接口') ]),
					E('th', { 'class': 'th' }, [ _('地址族') ]),
					E('th', { 'class': 'th' }, [ _('状态') ])
				])
			].concat(rows)),
			E('div', { 'class': 'sw-actions' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						return self.handlePersistAuto(ev);
					}
				}, [ _('固化到配置') ])
			])
		]);
	},

	/* 把自动发现的线路写进 config interface（之后的编辑/保存都走正常表格） */
	handlePersistAuto: function(ev) {
		var self = this;

		/*
		 * 把「收集 auto 列表 + 写 uci」全部放进 Promise 链里执行：
		 * 此前这些是 return 之前的同步代码，任何 API 抛异常都会直接逃出方法，
		 * 末尾的 .catch 根本接不住 —— 表现就是「点击没反应、也没有任何提示」。
		 */
		return Promise.resolve().then(function() {
			var st = self.state || {};
			var all = (st.ifaces || {});
			var list = [];

			if (Array.isArray(all))
				list = all;
			else
				for (var k in all)
					if (all[k] && all[k].name)
						list.push(all[k]);

			return list.filter(function(f) { return f && f.auto === true; });
		}).then(function(auto) {
			if (!auto.length)
				return 0;

			for (var i = 0; i < auto.length; i++) {
				var f = auto[i];
				var sec = String(f.name);

				uci.add('smartwan', 'interface', sec);
				uci.set('smartwan', sec, 'network', String(f.network || sec));
				uci.set('smartwan', sec, 'label', String(f.label || sec));
				uci.set('smartwan', sec, 'family', String(f.family || 'both'));
				uci.set('smartwan', sec, 'enabled', '1');
				uci.set('smartwan', sec, 'weight', String(f.weight || 1));
				uci.set('smartwan', sec, 'track_method', String(f.method || 'tcp'));
				uci.set('smartwan', sec, 'track_port', String(f.port || 443));

				/* 与 importIfaces 一致：list 类型用 uci.set 直接设数组，
				   不要用 uci.add_list 循环（新 add 的 named section 上 add_list 会出问题） */
				var tr = (Array.isArray(f.track) && f.track.length) ? f.track : [ 'baidu.com', '163.com' ];
				uci.set('smartwan', sec, 'track', tr);
			}

			return auto.length;
		}).then(function(count) {
			if (!count)
				return null;

			return uci.save()
				.then(function() { return callCommit('smartwan'); })
				.then(function() {
					/* 与 safeApply 一致：unload + load 清掉客户端「未保存」指示 */
					uci.unload('smartwan');
					return uci.load('smartwan');
				})
				.then(function() {
					document.dispatchEvent(new CustomEvent('uci-applied'));
					return safe(callReconfigure(), null);
				})
				.then(function() {
					self.notify(_('已固化') + ' ' + count + ' ' + _('条自动发现线路到配置'), 'info');
					window.setTimeout(function() { window.location.reload(); }, 1400);
				});
		}).catch(function(err) {
			self.notify(_('固化失败：') + errText(err), 'danger');
		});
	},

	renderImportPanel: function() {
		var self = this;
		var managed = uci.sections('smartwan', 'interface').length;
		var pending = this.networkCandidates().length;

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('导入线路') ]),
			E('div', { 'class': 'cbi-section-descr' }, [
				_('扫描 /etc/config/network，把还没有纳管的接口一键加成线路段。当前已纳管') + ' ' +
				String(managed) + ' ' + _('条，network 中还有') + ' ' + String(pending) + ' ' +
				_('个接口未纳管。导入只读取网络配置，不会修改它。')
			]),
			E('div', { 'class': 'sw-actions' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						return self.handleImport(ev);
					}
				}, [ _('从 /etc/config/network 导入未纳管接口') ])
			])
		]);
	},

	handleImport: function(ev) {
		var self = this;
		var list = this.networkCandidates();

		if (!list.length) {
			this.notify(_('没有发现未纳管的网络接口'), 'warning');
			return Promise.resolve();
		}

		var checks = [];
		var rows = [
			E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, [ _('导入') ]),
				E('th', { 'class': 'th' }, [ _('接口') ]),
				E('th', { 'class': 'th' }, [ _('协议') ]),
				E('th', { 'class': 'th' }, [ _('设备') ])
			])
		];

		for (var i = 0; i < list.length; i++) {
			var attrs = { 'type': 'checkbox' };

			if (list[i].wanish)
				attrs['checked'] = 'checked';

			var box = E('input', attrs);

			checks.push({ box: box, iface: list[i] });

			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ box ]),
				E('td', { 'class': 'td' }, [ String(list[i].name) ]),
				E('td', { 'class': 'td' }, [ list[i].proto || '—' ]),
				E('td', { 'class': 'td' }, [ list[i].device || '—' ])
			]));
		}

		function doImport() {
			var selected = [];

			for (var j = 0; j < checks.length; j++)
				if (checks[j].box.checked)
					selected.push(checks[j].iface);

			ui.hideModal();

			if (!selected.length) {
				self.notify(_('没有勾选任何接口'), 'warning');
				return Promise.resolve();
			}

			return self.importIfaces(selected);
		}

		ui.showModal(_('从 network 导入线路'), [
			E('p', {}, [
				_('下面这些接口在 /etc/config/network 中存在，但还没有对应的线路段。勾选后按接口名生成线路（段名会自动处理成合法字符）。')
			]),
			E('table', { 'class': 'table' }, rows),
			E('div', { 'class': 'alert-message' }, [
				_('默认只勾选看起来像 WAN 的接口（名字以 wan 开头，或协议为 pppoe/dhcp 等），请自行确认后再导入。')
			]),
			E('div', { 'class': 'alert-message' }, [
				_('导入只新增配置，不会重新下发；请核对探测目标与权重后点击「保存并应用」。')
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
					'class': 'cbi-button cbi-button-positive',
					'click': doImport
				}, [ _('导入') ])
			])
		]);

		return Promise.resolve();
	},

	importIfaces: function(selected) {
		var self = this;
		var used = {};
		var added = [];

		/* 先落盘当前表单，避免重新渲染时丢掉未保存的修改 */
		return Promise.resolve(this.map ? this.map.save() : null).then(function() {
			for (var i = 0; i < selected.length; i++) {
				var iface = selected[i];
				var name = self.logicalName(iface.name, used);

				uci.add('smartwan', 'interface', name);
				uci.set('smartwan', name, 'enabled', '1');
				uci.set('smartwan', name, 'network', iface.name);
				uci.set('smartwan', name, 'family', 'both');
				uci.set('smartwan', name, 'weight', '1');
				uci.set('smartwan', name, 'operator', 'auto');
				uci.set('smartwan', name, 'track_method', 'tcp');
				uci.set('smartwan', name, 'track_port', '443');
				uci.set('smartwan', name, 'track', ['baidu.com', '163.com']);

				if (iface.label)
					uci.set('smartwan', name, 'label', iface.label);

				added.push(name);
			}

			return uci.save();
		}).then(function() {
			self.notify(_('已导入') + ' ' + String(added.length) + ' ' + _('条线路，核对参数后请点击「保存并应用」'), 'info');
			self.refreshGrid();

			return added;
		}).catch(function(err) {
			self.notify(_('导入失败：') + errText(err), 'danger');
		});
	},

	refreshGrid: function() {
		var self = this;

		if (!this.gridHolder || !this.map)
			return;

		try {
			var node = this.map.render();

			Promise.resolve(node).then(function(res) {
				replaceChildren(self.gridHolder, [ res ]);
			});
		}
		catch (e) { }
	},

	/* 重新拉取 ubus status 并重绘只读列（运营商 / 公网 IP）。
	   新增线路或保存应用后，运行态快照在守护进程里已经更新，但浏览器仍持有页面加载时的旧快照，
	   必须主动刷新，否则新线路一直显示「未识别 / —」。 */
	refreshStatus: function() {
		var self = this;

		return safe(callStatus(), null).then(function(res) {
			self.state = res;
			self.refreshGrid();
			return res;
		});
	},

	/* --------------------------------------------------------------- */
	/* 保存 / 应用 / 重置                                                */
	/* --------------------------------------------------------------- */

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

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return this.map.save().then(function() {
			return uci.save();
		}).then(function() {
			self.notify(_('线路配置已保存，点击「保存并应用」后重新下发'), 'info');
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
				self.flash(_('线路配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.flash(_('线路配置已保存并重新下发'), 'info', true);

			/* 下发后刷新运行态，让运营商 / 公网 IP 列立即显示新线路的探测结果 */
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
