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
 * smartwan 全局设置页
 *
 * 把「启用多线负载」总开关放在「网络 → 多线管理 → 全局设置」下，
 * 解决之前总开关只藏在「状态 → 多线概览」页面底部、用户找不到的问题。
 *
 * 这里只编辑 config settings 段（与 overview.js 的全局设置是同一份 UCI 配置），
 * 保存后立即触发 smartwan/reconfigure 重新下发数据面。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var callVersion = rpc.declare({
	object: 'smartwan',
	method: 'version',
	reject: true
});

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
	reject: true
});

var callRestart = rpc.declare({
	object: 'smartwan',
	method: 'restart',
	reject: true
});

var callDnsExcludeClear = rpc.declare({
	object: 'smartwan',
	method: 'dns_exclude_clear',
	reject: true
});

function safe(promise, fallback) {
	return Promise.resolve(promise).then(function(res) {
		return res;
	}).catch(function() {
		return fallback;
	});
}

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
		return err.message;

	return String(err);
}

/*
 * 可选线路名：先按 uci 里的 config interface 顺序（与「线路」页的索引一致），
 * 再补上守护进程 status.ifaces 里多出来的运行态线路。
 * 「域名解析 → 解析请求出口线路」的下拉用它；一条都没有时退化成文本框。
 */
function lineNames(state) {
	var list = [];
	var seen = {};

	uci.sections('smartwan', 'interface', function(section, name) {
		if (!name || seen[name])
			return;

		seen[name] = true;
		list.push(name);
	});

	var ifaces = (state && state.ifaces) ? state.ifaces : null;

	for (var name in ifaces) {
		if (!Object.prototype.hasOwnProperty.call(ifaces, name) || seen[name])
			continue;

		seen[name] = true;
		list.push(name);
	}

	return list;
}

return L.view.extend({
	load: function() {
		return Promise.all([
			uci.load('smartwan'),
			safe(callVersion(), null),
			safe(callStatus(), null)
		]);
	},

	render: function(data) {
		var self = this;
		var ver = (data && data[1]) || null;
		var geo = (ver && ver.geo_ready) || null;
		var geoOk = (geo && geo.ready === true);

		this.state = (data && data[2]) || null;

		loadCSS();

		var m = new form.Map('smartwan', _('全局设置'),
			_('多线负载总开关与全局参数。关闭总开关后不再生成 nftables 规则与路由规则，流量全部走主路由表；修改后点击「保存并应用」重新下发。'));

		/* 没有 GEO 数据就不给启用：下拉到 GEO 页下载后再回来打开。
		   后端 d_apply_inner 里还有一道硬门禁，这里只是把限制提前告诉用户。 */
		if (!geoOk) {
			var missTxt = (geo && geo.missing && geo.missing.length)
				? _('缺少集合：') + geo.missing.join('、')
				: _('尚未下载过 GEO 数据');

			m.description = E('div', {}, [
				E('div', { 'class': 'alert-message danger' }, [
					_('GEO 数据未就绪，插件无法启用（') + missTxt + _('）。请先到「GEO 库」页面点「立即更新」下载数据，再来这里打开总开关。')
				])
			]);
		}

		var s = m.section(form.TypedSection, 'settings', _('基础参数'));
		s.anonymous = true;

		var o;

		o = s.option(form.Flag, 'enabled', _('启用多线负载（总开关）'),
			geoOk
				? _('关闭后不再生成任何 nftables / 路由规则，所有流量走主路由表。')
				: _('GEO 数据未就绪，暂时无法启用。请先下载 GEO 数据。'));
		o.default = o.enabled;
		o.rmempty = false;

		if (!geoOk) {
			/* 只读展示当前值，禁止在这里打开 */
			o.readonly = true;
			o.write = function(section_id, value) {
				/* 未就绪时保持原值（0），不允许打开 */
				return null;
			};
		}

		o = s.option(form.Button, '_restart', _('重启服务'),
			_('一键重启整个 smartwan 守护进程（不影响其它网络服务）。改了外部脚本、或想立即重载全部状态时使用。'));
		o.inputstyle = 'apply';
		o.onclick = function(ev) {
			return callRestart().then(function() {
				self.notify(_('服务正在重启，约 3 秒后自动刷新页面…'), 'info');
				window.setTimeout(function() { window.location.reload(); }, 3000);
			}).catch(function(err) {
				self.notify(_('重启服务失败：') + errText(err), 'danger');
			});
		};

		o = s.option(form.Flag, 'ipv6', _('下发 IPv6 路由规则'),
			_('关闭后只处理 IPv4 流量。'));
		o.default = o.enabled;

		o = s.option(form.ListValue, 'switch_mode', _('切换线路时的会话处理'),
			_('secured 保留已建立会话直到自然结束（推荐）；fast 立即清理旧会话，会断开正在进行的连接。'));
		o.value('secured', _('secured（保留旧会话，推荐）'));
		o.value('fast', _('fast（立即清理旧会话）'));
		o.default = 'secured';
		o.rmempty = false;

		o = s.option(form.ListValue, 'default_target', _('未命中策略时的动作'),
			_('balance 参与多线负载均衡；main 直接走主路由表。'));
		o.value('balance', _('参与多线负载均衡'));
		o.value('main', _('走主路由表'));
		o.default = 'balance';
		o.rmempty = false;

		o = s.option(form.Value, 'mark', _('fwmark 基址'),
			_('十六进制字符串，例如 0x10000。第 i 条线路的 mark = 基址 + i * 0x1000。'));
		o.default = '0x10000';
		o.placeholder = '0x10000';

		o = s.option(form.Value, 'mark_mask', _('fwmark 掩码'),
			_('十六进制字符串，必须覆盖「基址 + i*0x1000」的全部变化位；默认 0x1f000 覆盖 16 条线路。写成无法区分线路的值会被插件自动纠正。'));
		o.default = '0x1f000';
		o.placeholder = '0x1f000';

		o = s.option(form.Value, 'table_start', _('路由表号基址'),
			_('第 i 条线路使用 table_start + i 作为路由表号，同时作为 ip rule 的优先级。'));
		o.datatype = 'uinteger';
		o.default = '100';
		o.placeholder = '100';

		o = s.option(form.Value, 'sticky', _('会话保持时间（秒）'),
			_('用于 UDP 类会话的保持时间提示，0 表示使用默认值。'));
		o.datatype = 'uinteger';
		o.default = '600';
		o.placeholder = '600';

		/* ---- 域名解析 ---- */

		/* 自建解析让域名策略在代理之前就能命中真实 IP：代理在场时 dnsmasq 返回的是 FakeIP，
		   把 FakeIP 填进集合等于没填，所以由 smartwan 自己向上游 DNS 解析并写集合。 */
		s = m.section(form.TypedSection, 'settings', _('域名解析'),
			_('自建解析让域名策略在代理之前就能命中真实 IP：smartwan 直接向上游 DNS 解析策略里的域名，把真实 IP 写进 nft 集合，不再依赖 dnsmasq 的 nftset。'));
		s.anonymous = true;

		o = s.option(form.ListValue, 'dns_mode', _('解析模式'),
			_('off 只用 dnsmasq nftset（老行为）；self 自建解析优先，并且不再让 dnsmasq 为这些域名写 nftset（推荐，代理环境）；both 两套并存；own 在 self 基础上顺带解析线路探测目标域名，完全自给自足。'));
		o.value('off', _('off（只用 dnsmasq nftset）'));
		o.value('self', _('self（自建解析优先，推荐）'));
		o.value('both', _('both（两套并存）'));
		o.value('own', _('own（完全自给自足）'));
		o.default = 'self';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'dns_servers', _('上游 DoH DNS'),
			_('按顺序尝试，第一个能返回地址的就用；默认腾讯 / 阿里云两个国内 DoH。这里填 https:// 开头的 DoH 端点前缀（不含 ?name/type 参数）。'));
		o.datatype = 'string';
		o.placeholder = 'https://doh.pub/dns-query';

		o = s.option(form.Button, '_dns_exclude_clear', _('清理排除名单'),
			_('一键清空自建解析的排除名单；下次解析会重新尝试这些域名。'));
		o.inputstyle = 'reset';
		o.onclick = function(ev) {
			return callDnsExcludeClear().then(function() {
				self.notify(_('排除名单已清理，下次解析会重新尝试'), 'info');
			}).catch(function(err) {
				self.notify(_('清理失败：') + errText(err), 'danger');
			});
		};

		o = s.option(form.Value, 'dns_refresh', _('重新解析周期（秒）'),
			_('守护进程每 30 秒检查一次，真正重新解析由这个周期决定；范围 60-86400。'));
		o.datatype = 'range(60,86400)';
		o.default = '300';
		o.placeholder = '300';

		o = s.option(form.Value, 'dns_ttl', _('解析结果缓存有效期（秒）'),
			_('展示用的缓存有效期，范围 60-86400；实际刷新以「重新解析周期」为准。'));
		o.datatype = 'range(60,86400)';
		o.default = '600';
		o.placeholder = '600';

		o = s.option(form.Value, 'dns_max_ips', _('单域名最多写入地址数'),
			_('单个域名最多写进集合的地址数，范围 1-128；防止多 CDN 域名把集合撑爆。'));
		o.datatype = 'range(1,128)';
		o.default = '16';
		o.placeholder = '16';

		var lines = lineNames(this.state);

		if (lines.length) {
			o = s.option(form.ListValue, 'dns_line', _('解析请求出口线路'),
				_('解析请求从哪条线路出去：auto 用第一条可调度线路，none 不打标走主路由表，也可以直接选一条具体线路。作用是绕过代理对 DNS 的劫持，让集合里填进真实 IP。'));
			o.value('auto', _('auto（第一条可调度线路）'));
			o.value('none', _('none（不打标，走主路由表）'));

			for (var i = 0; i < lines.length; i++)
				o.value(lines[i], lines[i]);

			o.default = 'auto';
			o.rmempty = false;
		}
		else {
			o = s.option(form.Value, 'dns_line', _('解析请求出口线路'),
				_('没有读到线路列表，可以直接填写：auto（第一条可调度线路）、none（不打标，走主路由表）或具体线路名。'));
			o.default = 'auto';
			o.placeholder = 'auto';
		}

		this.map = m;

		return m.render();
	},

	handleSave: function(ev) {
		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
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
			return callReconfigure().catch(function(err) {
				self.flash(_('配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.flash(_('配置已保存并重新下发'), 'info', true);
		}).catch(function(err) {
			self.flash(_('保存或应用失败：') + errText(err), 'danger');
		});
	},

	handleReset: function(ev) {
		if (this.map)
			return this.map.reset();

		return Promise.resolve();
	},

	/*
	 * 本页之前只调用 self.notify 却没有定义这个方法（L.view 基类不提供），
	 * 导致「重启服务 / 保存并应用」成功或失败都没有任何提示，看起来像没反应。
	 * 这里补上，和其它页面保持一致。
	 */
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
});
