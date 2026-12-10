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
 * smartwan 策略路由页：编辑 uci /etc/config/smartwan 中的 config policy 段
 *
 * 字段与 docs/design.md 3.4 一一对应：
 *   enabled / priority / label / src_ip / src_mac / src_port / dst_ip /
 *   dst_domain / dst_port / proto / target / schedule(预留) / counter
 *
 * 表格按优先级升序自动排列（数值越小越先匹配）。
 * 修改优先级后点「保存并应用」即可生效，无需手动排序按钮。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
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

/* 保留 mark 必须是 0x 开头的十六进制（与 proxy.js 一致的校验） */
function validMark(v) {
	return /^0x[0-9a-fA-F]+$/.test(String(v));
}

/* uci 的 list 值可能是标量也可能是数组，统一成数组 */
function toArray(v) {
	if (v == null)
		return [];

	return Array.isArray(v) ? v : [ v ];
}

/* 保留 mark 里的非法项（保存前兜底校验） */
function reservedMarkIssues() {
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
}

function toInt(v, def) {
	var n = parseInt(v, 10);

	return isNaN(n) ? def : n;
}

function orderedPolicies() {
	var list = [];

	uci.sections('smartwan', 'policy', function(section, name) {
		list.push({
			name: name,
			priority: toInt(section.priority, 100),
			index: toInt(section['.index'], 0)
		});
	});

	list.sort(function(a, b) {
		if (a.priority != b.priority)
			return a.priority - b.priority;

		return a.index - b.index;
	});

	return list;
}

function matchText(section_id) {
	var parts = [];
	var fields = [
		[ 'src_ip', _('源地址') ],
		[ 'src_mac', _('源 MAC') ],
		[ 'src_port', _('源端口') ],
		[ 'dst_ip', _('目的地址') ],
		[ 'match_geo', _('运营商') ],
		[ 'dst_domain', _('域名') ],
		[ 'dst_port', _('目的端口') ],
		[ 'proto', _('协议') ]
	];

	var geoLabels = { cn: _('国内'), not_cn: _('非国内'), telecom: _('电信'), unicom: _('联通'), mobile: _('移动'), cernet: _('教育网') };

	for (var i = 0; i < fields.length; i++) {
		var value = uci.get('smartwan', section_id, fields[i][0]);

		if (value == null || value === '')
			continue;

		if (Array.isArray(value))
			value = value.join(', ');

		if (fields[i][0] === 'match_geo' && geoLabels[value])
			value = geoLabels[value];

		parts.push(fields[i][1] + ': ' + String(value));
	}

	return parts.length ? parts.join('; ') : _('不限（所有流量）');
}

return view.extend({
	load: function() {
		loadCSS();

		return uci.load('smartwan');
	},

	render: function() {
		var m, s, o;
		var self = this;

		m = new form.Map('smartwan', _('策略路由'),
			_('规则按优先级升序匹配，命中即停止。数值越小越先匹配；修改优先级后点「保存并应用」即可生效。'
			  + '页面下方的「代理兼容设置」是代理共存相关的开关（尊重外部 mark、工作模式、保留 mark、代理出站选路等）；'
			  + '只读的冲突审计在「兼容提醒」页。'));

		s = m.section(form.GridSection, 'policy', _('策略列表'),
			_('点击「More…」编辑该策略的全部匹配条件。表格已按优先级自动排序。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加策略');
		s.max_cols = 10;
		s.sortable = false;

		/* 列表显示顺序：已启用的排前面；各自内部仍按优先级升序（不改匹配顺序语义） */
		s.cfgsections = function() {
			var names = orderedPolicies().map(function(p) { return p.name; });
			var enabled = [];
			var disabled = [];

			for (var i = 0; i < names.length; i++) {
				var name = names[i];

				/* enabled 未设置视为启用（后端默认 true）；只有显式 '0' 算禁用 */
				if (uci.get('smartwan', name, 'enabled') !== '0')
					enabled.push(name);
				else
					disabled.push(name);
			}

			return enabled.concat(disabled);
		};

		this.map = m;

		s.sectiontitle = function(section_id) {
			var label = uci.get('smartwan', section_id, 'label');

			if (label)
				return '%s (%s)'.format(label, section_id);

			return section_id;
		};

		/* 新增策略：自动生成不重复的段名，并把优先级排在最后 */
		s.handleAdd = function(ev) {
			var grid = this;

			/*
			 * 先保存表格当前未提交的编辑（备注 label、目标 target 等）。
			 *
			 * 真机踩到：不先 save 就直接 uci.add + 打开弹窗，表格里刚填的
			 * 备注 / 选定的目标线路会丢失 —— 连续添加策略时，前一条的备注变空、
			 * 目标回退成默认 balance。save(null, true) 会 parse 表格 + 写回 uci 内存。
			 */
			return grid.map.save(null, true).then(function() {
				var list = orderedPolicies();
				var priority = list.length ? (list[list.length - 1].priority + 100) : 100;
				var n = 1;
				var name = 'policy1';

				while (uci.get('smartwan', name) != null) {
					n++;
					name = 'policy' + n;
				}

				uci.add('smartwan', 'policy', name);
				uci.set('smartwan', name, 'enabled', '1');
				uci.set('smartwan', name, 'priority', String(priority));
				uci.set('smartwan', name, 'target', 'balance');
				uci.set('smartwan', name, 'counter', '1');

				try {
					if (typeof(grid.renderMoreOptionsModal) == 'function')
						return grid.renderMoreOptionsModal(name);
				}
				catch (e) { }

				return Promise.resolve();
			});
		};

		/* ---- 表格列 ---- */

		o = s.option(form.Value, 'priority', _('优先级'));
		o.modalonly = false;
		o.editable = true;
		o.datatype = 'range(1,9999)';
		o.default = '100';
		o.rmempty = false;
		o.width = '80px';

		o = s.option(form.Value, 'label', _('备注'));
		o.modalonly = false;
		o.editable = true;
		o.placeholder = _('例如：办公网走第二线路');

		o = s.option(form.ListValue, 'target', _('目标'));
		o.modalonly = false;
		o.editable = true;
		o.default = 'balance';
		o.rmempty = false;

		uci.sections('smartwan', 'interface', function(section, name) {
			var label = section.label || name;

			o.value(name, _('线路') + ' ' + label);
		});

		o.value('balance', _('负载均衡（多线调度）'));
		o.value('main', _('主路由表（不参与多线）'));
		o.value('block', _('阻断（丢弃新连接）'));

		/* 地址族只读列：与弹窗里的 family 下拉同源，这里只做一列速览 */
		o = s.option(form.DummyValue, '_family', _('地址族'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var fam = uci.get('smartwan', section_id, 'family');

			if (fam === 'ipv6')
				return E('small', {}, [ _('仅 IPv6') ]);

			if (fam === 'both')
				return E('small', {}, [ _('IPv4 + IPv6') ]);

			return E('small', {}, [ _('仅 IPv4') ]);
		};

		o = s.option(form.DummyValue, '_match', _('匹配条件'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			return E('small', {}, [ matchText(section_id) ]);
		};

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.modalonly = false;
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		/* ---- 弹窗字段 ---- */

		/*
		 * 地址族**必选**，只有 IPv4 / IPv6 两种。
		 *
		 * 不提供「IPv4 + IPv6」的原因：一条策略只有一个 target，而单栈线路
		 * （PPPoE 双栈里 wan=移动V4、wan16=联通V6 很常见）只承载一个地址族。
		 * 若允许双栈，指向 wan1 的策略会给 IPv6 流量打上 wan1 的 mark，
		 * 而 wan1 没有 IPv6 路由表 —— 该 mark 只会让流量落到「非代理 mark → tun」
		 * 的规则上，IPv6 部分静默失效。所以双栈场景请建两条策略。
		 */
		o = s.option(form.ListValue, 'family', _('地址族'),
			_('本规则匹配哪一族流量。选「IPv4 + IPv6」时，目标为负载均衡/主路由表可一条策略同时管双栈'
			  + '（自动按族分流）；若目标是具体单栈线路，插件会自动剔除该线路不支持的地址族并提示。'));
		o.modalonly = true;
		o.default = 'ipv4';
		o.rmempty = false;
		o.value('both', _('IPv4 + IPv6'));
		o.value('ipv4', _('仅 IPv4'));
		o.value('ipv6', _('仅 IPv6'));

		o = s.option(form.DynamicList, 'src_ip', _('源地址'));
		o.modalonly = true;
		o.placeholder = '192.168.2.0/24';
		o.description = _('源地址段，CIDR 或单个 IP，可填多项');

		o = s.option(form.DynamicList, 'src_mac', _('源 MAC 地址'));
		o.modalonly = true;
		o.datatype = 'macaddr';
		o.placeholder = 'AA:BB:CC:DD:EE:FF';
		o.description = _('源 MAC 地址，可填多项');

		o = s.option(form.Value, 'src_port', _('源端口'));
		o.modalonly = true;
		o.datatype = 'list(portrange)';
		o.placeholder = '8000-8100 8080';
		o.description = _('空格分隔，支持范围写法，例如 8000-8100 8080');

		o = s.option(form.DynamicList, 'dst_ip', _('目的地址'));
		o.modalonly = true;
		o.placeholder = '10.99.99.0/24';
		o.description = _('目的地址段，CIDR 或单个 IP，可填多项');

		o = s.option(form.ListValue, 'match_geo', _('目的运营商'));
		o.modalonly = true;
		o.default = '';
		o.rmempty = true;
		o.value('', _('不限'));
		o.value('cn', _('国内（中国）'));
		o.value('not_cn', _('非国内'));
		o.value('telecom', _('电信'));
		o.value('unicom', _('联通'));
		o.value('mobile', _('移动'));
		o.value('cernet', _('教育网'));
		o.description = _('按 GEO 库匹配目的地址所属运营商；需要 GEO 数据已就绪。选「电信」则目的地址属于电信 CIDR 时命中本规则');

		o = s.option(form.DynamicList, 'dst_domain', _('目的域名'));
		o.modalonly = true;
		o.placeholder = 'example.com';
		o.description = _('通过 dnsmasq nftset 匹配，需要安装 dnsmasq-full；也可以在「域名分流」页批量导入');

		o = s.option(form.Value, 'dst_port', _('目的端口'));
		o.modalonly = true;
		o.datatype = 'list(portrange)';
		o.placeholder = '443 8000-8100';
		o.description = _('空格分隔，支持范围写法');

		o = s.option(form.MultiValue, 'proto', _('协议'));
		o.modalonly = true;
		o.multiple = true;
		o.placeholder = _('不限');
		o.value('tcp', _('tcp'));
		o.value('udp', _('udp'));
		o.value('icmp', _('icmp'));
		o.value('icmpv6', _('icmpv6'));

		o = s.option(form.Flag, 'counter', _('统计命中数'));
		o.modalonly = true;
		o.default = o.enabled;
		o.description = _('为该规则生成 nftables 计数器，概览页可查看命中情况');

		o = s.option(form.Value, 'schedule', _('时间计划'));
		o.modalonly = true;
		o.placeholder = 'HH:MM-HH:MM';
		o.description = _('预留字段，v1 版本不生效，填写后会被忽略');

		this.map = m;

		/* 同一个 Map 里再挂一个「代理兼容设置」section，然后一次性渲染 */
		self.renderCompatOptions(m);

		return m.render();
	},

	/* --------------------------------------------------------------- */
	/* 保存 / 应用 / 重置                                                */
	/* --------------------------------------------------------------- */

	/*
	 * 代理兼容设置（原「代理兼容」页的共存设置，移到这里）。
	 *
	 * 刻意放进**同一个 form.Map**（而不是再建一个 Map 拼 DOM）：
	 * 两个独立 Map 合并渲染在 LuCI 里不可靠（保存/重置的状态各自独立，容易漏存），
	 * 同一 Map 下加一个 section 最简单也最稳。
	 */
	renderCompatOptions: function(m) {
		var s, o;

		/*
		 * 用 NamedSection 直接绑定 /etc/config/smartwan 里那唯一的 settings 段。
		 * TypedSection 会去遍历「所有 settings 类型的段」，在有多个 anonymous 段
		 * 或多个 section 混排时容易拿到空列表（真机踩过：区块整个不渲染）。
		 */
		s = m.section(form.NamedSection, 'settings', 'settings', _('代理兼容设置'));
		s.addremove = false;

		/*
		 * 放在区块最前面：这一项决定了「代理出站」到底服不服从本插件的路由策略，
		 * 是最容易踩的坑，所以用户一进页面就该看到。
		 */
		o = s.option(form.Flag, 'openbox_detach_iface', _('关闭内核的「出口网卡绑定」'),
			_('Open-Box 的 sing-box / mihomo 默认会「自动检测出口网卡」并用 SO_BINDTODEVICE 把出站连接绑死到某个网卡。'
			  + '这个绑定**优先于所有 ip rule**，所以「代理出站兜底线路」「代理内核跟随策略路由」对代理完全不起作用。'
			  + '开启本项后配套服务每 15 秒检查一次，被面板写回 true 时自动关掉并重启内核（会短暂断代理）。'
			  + '没装 Open-Box 时它不做任何事。'));
		o.default = o.enabled;

		o = s.option(form.Flag, 'respect_foreign_mark', _('尊重外部 mark'),
			_('开启后，包上已经存在不是本插件设置的 mark 时一律 return，交给代理插件自己的规则处理。接入代理插件时建议保持开启。'));
		o.default = o.enabled;
		o.rmempty = false;

		/*
		 * 非国内流量目标（从「分流模板」页迁移过来）：
		 * 只有关闭「尊重外部 mark」（smartwan 先选线）时，smartwan 才有机会
		 * 决定非国内流量走代理还是多线；开启「尊重外部 mark」时代理先接管，
		 * 此选项不生效，故设为不可选。
		 */
		o = s.option(form.ListValue, 'cn_fallback_target', _('非国内流量目标'),
			_('非国内 IPv4 流量的走向；接代理插件时建议选「代理插件（不干预）」，只用多线选负载均衡。'
			  + '仅在关闭「尊重外部 mark」时可选。'));
		o.value('main', _('主路由表（直连）'));
		o.value('balance', _('负载均衡（多线调度）'));
		o.value('proxy', _('代理插件（不干预）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			if (section.family === 'ipv4' || section.family === 'both')
				o.value(name, _('线路') + ' ' + (section.label || name) + ' (' + name + ')');
		});

		o.default = 'balance';
		o.rmempty = false;
		o.depends('respect_foreign_mark', '0');

		o = s.option(form.ListValue, 'cn_fallback_target6', _('非国内流量目标（IPv6）'),
			_('非国内 IPv6 流量的走向，与 IPv4 分开设置；接代理插件时建议选「代理插件（不干预）」。'
			  + '仅在关闭「尊重外部 mark」时可选。'));
		o.value('main', _('主路由表（直连）'));
		o.value('balance', _('负载均衡（多线调度）'));
		o.value('proxy', _('代理插件（不干预）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			if (section.family === 'ipv6' || section.family === 'both')
				o.value(name, _('线路') + ' ' + (section.label || name) + ' (' + name + ')');
		});

		o.default = 'balance';
		o.rmempty = false;
		o.depends('respect_foreign_mark', '0');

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

		o = s.option(form.ListValue, 'proxy_line', _('代理出站兜底线路'),
			_('代理内核（Open-Box / mihomo）的出站连接默认只走主路由表 —— 多线环境下代理服务器的连接会一直压在那条默认线路上。'
			  + '选一条线路作为兜底出口（当订阅出口/跟随策略没有命中时从这里出去）；不改变代理的保留 mark，只额外加一条优先级最低的 ip rule，'
			  + '代理自身的路由与回环保护逻辑不受影响。留空 = 自动选第一条非主路由线路（会写回配置）。'));
		o.default = '';
		o.rmempty = true;
		/* 空值 = 自动选第一条非主路由线路（后端 route.uc 解析）；none = 显式不干预走主路由 */
		o.value('none', _('不干预（走主路由表）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			var fam = String(section.family == null ? 'both' : section.family);

			if (section.enabled === '0')
				return;

			/* 只列有 IPv4 网关的线路 */
			if (fam !== 'ipv4' && fam !== 'both')
				return;

			o.value(name, _('线路') + ' ' + (section.label || name));
		});

		o = s.option(form.ListValue, 'proxy_line6', _('代理出站兜底线路（IPv6）'),
			_('代理内核的 IPv6 出站连接兜底走哪条 IPv6 线路。PPPoE 双栈的 v4/v6 常常挂在不同逻辑线路上'
			  + '（例如 wan=移动V4、wan6=移动V6），所以与上一项分开指定；同样只加 ip -6 rule，不改写代理的 mark。'
			  + '留空 = 自动选第一条非主路由线路（会写回配置）。'));
		o.default = '';
		o.rmempty = true;
		o.value('none', _('不干预（走主路由表）'));

		uci.sections('smartwan', 'interface', function(section, name) {
			var fam = String(section.family == null ? 'both' : section.family);

			if (section.enabled === '0')
				return;

			/* 只列有 IPv6 网关的线路 */
			if (fam !== 'ipv6' && fam !== 'both')
				return;

			o.value(name, _('线路') + ' ' + (section.label || name));
		});

		o = s.option(form.Flag, 'proxy_follow_policy', _('代理内核跟随策略路由'),
			_('多个代理服务器（节点）需要各走各的线路时开启：本插件会为每条「目的地址明确、且没有源地址/MAC/源接口条件」的策略'
			  + '生成一条 ip rule，把访问该目标的流量（包括代理内核的出站）导向策略指定的线路。'
			  + '不改写代理的保留 mark，只按目标地址选路由表。上方的「代理出站兜底线路」作为兜底，本项优先级更高。'));
		o.default = o.disabled;

		o = s.option(form.Value, 'fakeip_cidr', _('FakeIP 网段'),
			_('该网段内的目标一律交给代理内核，本插件不打 mark；不用 FakeIP 时可留空'));
		o.datatype = 'cidr4';
		o.placeholder = '198.19.0.0/16';

		return true;
	},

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

		var bad = reservedMarkIssues();

		if (bad.length) {
			self.notify(_('保留 mark 必须是十六进制，例如 0x2024') + '：' + bad.join(', ') + '；' + _('本次未保存'), 'danger');
			return Promise.resolve();
		}

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
		}).then(function() {
			self.notify(_('策略与代理兼容设置已保存，点击「保存并应用」后重新下发'), 'info');
		}).catch(function(err) {
			self.notify(_('保存失败：') + errText(err), 'danger');
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		var bad = reservedMarkIssues();

		if (bad.length) {
			self.notify(_('保留 mark 必须是十六进制，例如 0x2024') + '：' + bad.join(', ') + '；' + _('本次未应用'), 'danger');
			return Promise.resolve();
		}

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
		}).then(function() {
			return safeApply();
		}).then(function() {
			return callReconfigure().then(function() {
				return true;
			}).catch(function(err) {
				self.flash(_('策略与代理兼容设置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.flash(_('策略与代理兼容设置已保存并重新下发'), 'info', true);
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