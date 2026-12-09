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

return L.view.extend({
	load: function() {
		return Promise.all([
			uci.load('smartwan'),
			safe(callVersion(), null)
		]);
	},

	render: function(data) {
		var self = this;
		var ver = (data && data[1]) || null;
		var geo = (ver && ver.geo_ready) || null;
		var geoOk = (geo && geo.ready === true);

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
			_('十六进制字符串，例如 0xff0000，必须与基址所在位对齐。'));
		o.default = '0xff0000';
		o.placeholder = '0xff0000';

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
				self.notify(_('配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.notify(_('配置已保存并重新下发'), 'info');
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
