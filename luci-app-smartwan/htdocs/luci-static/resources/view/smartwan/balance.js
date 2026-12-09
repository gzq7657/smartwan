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
			_('weighted 按权重随机分配新连接；failover 只使用当前最优可用线路；hash 按五元组粘滞到同一条线路。'));
		o.value('weighted', _('weighted（按权重随机）'));
		o.value('failover', _('failover（只用最优线路）'));
		o.value('hash', _('hash（按五元组粘滞）'));
		o.default = 'weighted';
		o.rmempty = false;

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
				self.notify(_('负载均衡配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.notify(_('负载均衡配置已保存并重新下发'), 'info');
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
