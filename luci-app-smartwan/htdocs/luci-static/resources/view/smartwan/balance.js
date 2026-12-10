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
 * smartwan 负载均衡页：编辑 uci /etc/config/smartwan 中的 config balance 'balance'
 *
 * 字段与 docs/design.md 3.3 一一对应：
 *   enabled / mode(weighted|failover|hash) / members / sticky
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

return view.extend({
	load: function() {
		loadCSS();

		return uci.load('smartwan');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('smartwan', _('负载均衡'),
			_('未命中任何策略的流量按此处配置在多条线路之间分配。加权随机只作用于新建连接，已建立会话由 conntrack 标记保持不变。'));

		s = m.section(form.TypedSection, 'balance', _('调度参数'));
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('启用负载均衡'),
			_('关闭后未命中策略的流量按「全局设置 → 未命中策略时的动作」处理。'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.ListValue, 'mode', _('调度模式'),
			_('weighted 按权重随机分配新连接；failover 只使用当前最优可用线路；hash 按五元组粘滞到同一条线路；'
			  + 'operator 按目的地址运营商优先走对应运营商的线路，零命中回落 weighted。'));
		o.value('weighted', _('weighted（按权重随机）'));
		o.value('failover', _('failover（只用最优线路）'));
		o.value('hash', _('hash（按五元组粘滞）'));
		o.value('operator', _('operator（运营商优先）'));
		o.default = 'hash';
		o.rmempty = false;

		o = s.option(form.MultiValue, 'operator_priority', _('参与的运营商'),
			_('operator 模式下只对勾选的运营商做优先匹配；留空表示全部运营商都参与。'));
		o.multiple = true;
		o.value('telecom', _('电信'));
		o.value('unicom', _('联通'));
		o.value('mobile', _('移动'));
		o.value('cernet', _('教育网'));
		o.depends('mode', 'operator');

		o = s.option(form.MultiValue, 'members', _('参与线路'),
			_('留空表示所有已启用的非备用线路都参与调度。'));
		o.multiple = true;
		o.placeholder = _('全部启用线路');

		uci.sections('smartwan', 'interface', function(section, name) {
			var label = section.label || name;

			o.value(name, '%s (%s)'.format(label, name));
		});

		o = s.option(form.Value, 'sticky', _('会话保持时间（秒）'),
			_('0 表示跟随「全局设置」中的会话保持时间。仅作为 UDP 类会话的保持提示。'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.placeholder = '0';

		this.map = m;

		return m.render();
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
			self.notify(_('负载均衡配置已保存，点击「保存并应用」后重新下发'), 'info');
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
				self.flash(_('负载均衡配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.flash(_('负载均衡配置已保存并重新下发'), 'info', true);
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
