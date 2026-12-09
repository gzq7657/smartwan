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
 * smartwan 策略路由页：编辑 uci /etc/config/smartwan 中的 config policy 段
 *
 * 字段与 docs/design.md 3.4 一一对应：
 *   enabled / priority / label / src_ip / src_mac / src_port / dst_ip /
 *   dst_domain / dst_port / proto / target / schedule(预留) / counter
 *
 * 表格列只显示 名称、优先级、目标、匹配摘要、启用、排序按钮，
 * 其余字段在「More…」弹窗中编辑（max_cols 小于字段总数时自动出现）。
 */

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

/* 「分流模板」（split.js）写入的内置策略：优先级固定 50/60，不参与本页重排 */
var BUILTIN_POLICIES = [ 'auto_cn', 'auto_not_cn' ];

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

function movePolicy(name, dir) {
	/* split.js（分流模板）写入的内置策略，优先级固定 50/60，不参与重排 */
	if (BUILTIN_POLICIES.indexOf(name) >= 0) {
		ui.addNotification(null, E('p', {}, [ _('内置分流策略由「分流模板」页管理，优先级固定，不能在这里排序。') ]), 'info');
		return Promise.resolve();
	}

	var list = orderedPolicies();
	var pos = -1;

	for (var i = 0; i < list.length; i++) {
		if (list[i].name == name) {
			pos = i;
			break;
		}
	}

	var target = (pos < 0) ? -1 : pos + ((dir < 0) ? -1 : 1);

	if (pos < 0 || target < 0 || target >= list.length)
		return Promise.resolve();

	var item = list.splice(pos, 1)[0];

	list.splice(target, 0, item);

	/* 按新顺序重新编号：100、200、300…，避免相同优先级带来的歧义。
	 * 内置分流策略（split.js 写入的 auto_cn / auto_not_cn，优先级 50/60）
	 * 不参与重编号，否则会把「国内直连」模板挤到普通策略之后。 */
	var seq = 0;

	for (var j = 0; j < list.length; j++) {
		if (BUILTIN_POLICIES.indexOf(list[j].name) >= 0)
			continue;

		seq++;
		uci.set('smartwan', list[j].name, 'priority', String(seq * 100));
	}

	return uci.save().then(function() {
		return safeApply();
	}).then(function() {
		window.location.reload();
	}).catch(function(err) {
		ui.addNotification(null, E('p', {}, [ _('调整顺序失败：') + errText(err) ]), 'danger');
	});
}

function matchText(section_id) {
	var parts = [];
	var fields = [
		[ 'src_ip', _('源地址') ],
		[ 'src_mac', _('源 MAC') ],
		[ 'src_port', _('源端口') ],
		[ 'dst_ip', _('目的地址') ],
		[ 'dst_domain', _('域名') ],
		[ 'dst_port', _('目的端口') ],
		[ 'proto', _('协议') ]
	];

	for (var i = 0; i < fields.length; i++) {
		var value = uci.get('smartwan', section_id, fields[i][0]);

		if (value == null || value === '')
			continue;

		if (Array.isArray(value))
			value = value.join(', ');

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

		m = new form.Map('smartwan', _('策略路由'),
			_('规则按优先级升序匹配，命中即停止。优先级数值越小越先匹配；上移/下移会把所有策略按 100、200、300… 重新编号。'));

		s = m.section(form.GridSection, 'policy', _('策略列表'),
			_('点击「More…」编辑该策略的全部匹配条件。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加策略');
		s.max_cols = 6;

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
				if (typeof(grid.renderMoreOptionsModal) == 'function') {
					grid.renderMoreOptionsModal(name);
					return;
				}
			}
			catch (e) { }

			return grid.map.save(null, true);
		};

		/* ---- 表格列 ---- */

		o = s.option(form.Value, 'label', _('备注'));
		o.modalonly = false;
		o.editable = true;
		o.placeholder = _('例如：办公网走第二线路');

		o = s.option(form.Value, 'priority', _('优先级'));
		o.modalonly = false;
		o.editable = true;
		o.datatype = 'range(1,9999)';
		o.default = '100';
		o.rmempty = false;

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

		o = s.option(form.DummyValue, '_move', _('排序'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			return E('span', { 'class': 'sw-actions' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'title': _('上移'),
					'click': function(ev) {
						ev.preventDefault();
						return movePolicy(section_id, -1);
					}
				}, [ '↑' ]),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'title': _('下移'),
					'click': function(ev) {
						ev.preventDefault();
						return movePolicy(section_id, 1);
					}
				}, [ '↓' ])
			]);
		};

		/* ---- 弹窗字段 ---- */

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
			self.notify(_('策略配置已保存，点击「保存并应用」后重新下发'), 'info');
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
				self.notify(_('策略配置已保存，但重新下发失败：') + errText(err), 'danger');
				return false;
			});
		}).then(function(ok) {
			if (ok)
				self.notify(_('策略配置已保存并重新下发'), 'info');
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
