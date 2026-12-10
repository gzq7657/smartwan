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
 * smartwan GEO 数据集页（docs/design-v2.md 第 2.4 / 5 / 6 节）
 *
 * 数据来源：
 *   ubus smartwan geo_status  —— 各 nft 集合的条数、更新时间、元素文件是否存在，
 *                               busy（后台更新中）、dir（数据目录）、set_list 等
 *   ubus smartwan geo_update  —— 异步触发 smartwan-geo（force=true 忽略更新间隔）：
 *                               返回 { ok, started, updated:[], errors:[] }，
 *                               started=true 表示已在后台执行，脚本完成后自会
 *                               ubus call geo_reload 重下发，页面**不能**再补一次
 *   ubus smartwan geo_reload  —— 手动重新下发数据面（「重新下发数据面」按钮）
 *   uci  smartwan 的 config geo 'geo' 段
 *
 * uci 字段（design-v2 2.4）：
 *   enabled / auto_update / update_interval / source
 *   cn_direct / cn_target / cn_fallback_target 由「分流模板」页编辑，本页不改动。
 *
 * 元素文件固定为 /usr/share/smartwan/data/<集合名>.nft（design-v2 3.1），
 * 后端未回写 exists 时该列显示「未知」，把鼠标悬停在列上可以看到期望路径。
 */

var callGeoStatus = rpc.declare({
	object: 'smartwan',
	method: 'geo_status',
	reject: true
});

var callGeoUpdate = rpc.declare({
	object: 'smartwan',
	method: 'geo_update',
	params: [ 'force' ],
	reject: true
});

var callGeoReload = rpc.declare({
	object: 'smartwan',
	method: 'geo_reload',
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

function safe(promise, fallback) {
	return Promise.resolve(promise).then(function(res) {
		return (res != null) ? res : fallback;
	}).catch(function() {
		return fallback;
	});
}

function toArray(v) {
	if (v == null || v === '')
		return [];

	return Array.isArray(v) ? v : [ v ];
}

function pad2(n) {
	return (n < 10) ? '0' + n : String(n);
}

function fmtTime(v) {
	if (v == null || v === '')
		return '—';

	var n = Number(v);

	if (isNaN(n))
		return String(v);

	/* 兼容秒与毫秒两种时间戳，也兼容 "2026-12-08 10:00" 这类字符串 */
	var ms = (n > 0 && n < 1e11) ? n * 1000 : n;
	var d = new Date(ms);

	if (isNaN(d.getTime()))
		return String(v);

	return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
		' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

function fmtCount(v) {
	if (v == null || v === '')
		return '—';

	var n = Number(v);

	return isNaN(n) ? String(v) : String(n);
}

/* 条数：geo_status 用 count，sets.json 用 elements，两者都兼容 */
function setCount(info) {
	if (info == null)
		return null;

	if (info.count != null)
		return info.count;

	if (info.elements != null)
		return info.elements;

	if (info.lines != null)
		return info.lines;

	return null;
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

/* uci 里的数据源格式为「名字:类型:URL」，类型为 cidr 或 apnic */
function sourceList() {
	var raw = toArray(uci.get('smartwan', 'geo', 'source'));
	var out = [];

	for (var i = 0; i < raw.length; i++) {
		var text = String(raw[i]);
		var parts = text.split(':');

		if (parts.length < 3) {
			out.push({ name: (parts[0] || ''), type: '', url: text, raw: text });
			continue;
		}

		out.push({
			name: parts[0],
			type: parts[1],
			url: parts.slice(2).join(':'),
			raw: text
		});
	}

	return out;
}

/* 集合名 → 数据源名：cn_v4 → cn，isp_telecom_v6 → telecom */
function setSourceName(setName) {
	var s = String(setName || '').replace(/_(v4|v6)$/, '');

	if (s.indexOf('isp_') === 0)
		s = s.substring(4);

	return s;
}

/* ------------------------------------------------------------------ */
/* 页面                                                                */
/* ------------------------------------------------------------------ */

return view.extend({
	load: function() {
		loadCSS();

		return Promise.all([
			uci.load('smartwan'),
			safe(callGeoStatus(), null)
		]).then(function(data) {
			/* config geo 'geo' 段可能还没写入（老配置升级上来），这里补一个匿名段，保存时一起持久化 */
			if (uci.get('smartwan', 'geo') == null)
				uci.add('smartwan', 'geo', 'geo');

			return [ data[0], data[1] ];
		});
	},

	render: function(data) {
		var self = this;

		this.status = (data && data[1]) || null;
		this.pollHandle = null;

		this.alertNode = E('div', {}, []);
		this.setsNode = E('div', {}, []);
		this.formNode = E('div', {}, []);

		this.updateBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'click': function(ev) {
				return self.handleUpdate(ev);
			}
		}, [ _('立即更新') ]);

		this.reloadBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				return self.handleReload(ev);
			}
		}, [ _('重新下发数据面') ]);

		this.refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				return self.refreshStatus();
			}
		}, [ _('立即刷新') ]);

		this.updateStatusView();

		var page = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('GEO 数据集') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('运营商识别与国内/非国内分流依赖这里的 CIDR 库。数据由 smartwan-geo 从数据源拉取、合并成 nft 集合，元素文件放在 /usr/share/smartwan/data/。')
				]),
				this.alertNode
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('集合状态') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('条数是集合里的地址段数量；元素文件缺失表示该集合还没有生成，相关分流规则会被跳过。')
				]),
				this.setsNode,
				E('div', { 'class': 'sw-actions' }, [
					this.updateBtn,
					this.reloadBtn,
					this.refreshBtn
				])
			]),
			this.formNode
		]);

		return Promise.resolve(this.renderSettings()).then(function(formNode) {
			replaceChildren(self.formNode, [ formNode ]);
			return page;
		});
	},

	/* -------------------------------------------------------------- */
	/* uci 表单：config geo 'geo'                                      */
	/* -------------------------------------------------------------- */

	renderSettings: function() {
		var m, s, o;

		m = new form.Map('smartwan', _('GEO 库设置'),
			_('数据源格式为「名字:类型:URL」，类型 cidr 表示纯 CIDR 列表，apnic 表示 APNIC delegated stats 行。名字会决定生成的集合前缀（cn → cn_v4/cn_v6，telecom → isp_telecom_v4/isp_telecom_v6）。'));

		s = m.section(form.TypedSection, 'geo', _('基础参数'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('启用 GEO 库'),
			_('关闭后不再做运营商自动识别，也不生成国内/非国内分流规则。'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.Flag, 'auto_update', _('自动更新'),
			_('由守护进程每天在指定时间定时刷新数据源。'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.ListValue, 'daily_time', _('每天更新时间'),
			_('守护进程每天在这个时间点检查并更新 GEO 数据。'));
		for (var h = 0; h < 24; h++)
			o.value((h < 10 ? '0' : '') + h + ':00', (h < 10 ? '0' : '') + h + ':00');
		o.default = '04:00';
		o.rmempty = false;
		o.depends('auto_update', '1');

		o = s.option(form.DynamicList, 'source', _('数据源'),
			_('每行一项，格式为 名字:类型:URL，例如 cn:cidr:https://example.com/china46.txt。地址族由 smartwan-cidr 合并时区分，不用在名字里写 v4 / v6。'));
		o.placeholder = 'cn:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt';

		this.map = m;

		return m.render();
	},

	/* -------------------------------------------------------------- */
	/* 状态视图                                                        */
	/* -------------------------------------------------------------- */

	updateStatusView: function() {
		var st = this.status;
		var nodes = [];

		if (!st) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('无法获取 GEO 状态：smartwand 可能未运行，或 ubus 方法 geo_status 不可用。')
			]));

			this.setBusy(this.updateBtn, false, _('立即更新'));
			this.stopBusyPoll();

			replaceChildren(this.alertNode, nodes);
			this.updateSetsView();
			return;
		}

		var busy = truthy(st.busy, false);
		var enabled = (st.enabled == null)
			? truthy(uci.get('smartwan', 'geo', 'enabled'), true)
			: truthy(st.enabled, true);

		if (busy) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('GEO 数据正在后台更新（完成后自动重新下发），下面的条数会在完成后刷新。')
			]));
		}

		nodes.push(E('div', { 'class': enabled ? 'alert-message success' : 'alert-message warning' }, [
			enabled ? _('GEO 库已启用') : _('GEO 库已关闭（不做运营商识别与国内分流）')
		]));

		var rows = [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td sw-label' }, [ _('最近更新') ]),
				E('td', { 'class': 'td' }, [ fmtTime(st.last_update) ])
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td sw-label' }, [ _('自动更新') ]),
				E('td', { 'class': 'td' }, [
					(st.auto_update == null) ? '—' : (truthy(st.auto_update, false) ? _('已开启') : _('已关闭'))
				])
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td sw-label' }, [ _('数据源') ]),
				E('td', { 'class': 'td' }, [ String(sourceList().length) + ' ' + _('项') ])
			])
		];

		if (st.dir)
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td sw-label' }, [ _('数据目录') ]),
				E('td', { 'class': 'td' }, [ E('code', {}, [ String(st.dir) ]) ])
			]));

		nodes.push(E('table', { 'class': 'table' }, rows));

		/* 后台更新时按钮保持禁用，轮询 geo_status 直到 busy=false */
		this.setBusy(this.updateBtn, busy, busy ? _('后台更新中…') : _('立即更新'));

		if (busy)
			this.startBusyPoll();
		else
			this.stopBusyPoll();

		replaceChildren(this.alertNode, nodes);
		this.updateSetsView();
	},

	/* 只在后台更新期间轮询 geo_status（5 秒），完成后自动停 */
	startBusyPoll: function() {
		var self = this;

		if (this.pollHandle != null || typeof(poll.add) !== 'function')
			return;

		this.pollHandle = poll.add(function() {
			return safe(callGeoStatus(), null).then(function(res) {
				if (res) {
					self.status = res;
					self.updateStatusView();
				}

				if (!res || !truthy(res.busy, false))
					self.stopBusyPoll();
			});
		}, 5);
	},

	stopBusyPoll: function() {
		if (this.pollHandle != null && typeof(poll.remove) === 'function')
			poll.remove(this.pollHandle);

		this.pollHandle = null;
	},

	updateSetsView: function() {
		var st = this.status || {};
		var sets = st.sets || {};
		var srcs = sourceList();
		var names = [];
		var nodes = [];

		for (var key in sets) {
			if (Object.prototype.hasOwnProperty.call(sets, key))
				names.push(key);
		}

		names.sort();

		if (!names.length) {
			nodes.push(E('div', { 'class': 'alert-message' }, [
				_('还没有生成任何集合。第一次安装后请点击「立即更新」拉取数据源。')
			]));
		}
		else {
			var rows = [];

			for (var i = 0; i < names.length; i++) {
				var name = names[i];
				var info = sets[name] || {};
				var src = null;

				for (var j = 0; j < srcs.length; j++) {
					if (srcs[j].name && srcs[j].name === setSourceName(name)) {
						src = srcs[j];
						break;
					}
				}

				var existsText = '—';

				if (info.exists === true || info.file_exists === true)
					existsText = _('存在');
				else if (info.exists === false || info.file_exists === false)
					existsText = _('缺失');
				else if (typeof(info.file) === 'string' && info.file !== '')
					/* sets.json 只登记已生成的文件，有 file 字段即视为存在 */
					existsText = _('存在');

				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ E('code', {}, [ name ]) ]),
					E('td', { 'class': 'td' }, [ fmtCount(setCount(info)) ]),
					E('td', { 'class': 'td' }, [ fmtTime(info.updated) ]),
					E('td', { 'class': 'td', 'title': '/usr/share/smartwan/data/' + name + '.nft' }, [ existsText ]),
					E('td', { 'class': 'td' }, [ src ? (src.url || src.raw) : '—' ])
				]));
			}

			nodes.push(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, [ _('集合') ]),
					E('th', { 'class': 'th' }, [ _('条数') ]),
					E('th', { 'class': 'th' }, [ _('更新时间') ]),
					E('th', { 'class': 'th' }, [ _('元素文件') ]),
					E('th', { 'class': 'th' }, [ _('数据源') ])
				])
			].concat(rows)));
		}

		replaceChildren(this.setsNode, nodes);
	},

	refreshStatus: function() {
		var self = this;

		return safe(callGeoStatus(), null).then(function(res) {
			self.status = res;
			self.updateStatusView();
			return res;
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

	setBusy: function(btn, busy, text) {
		if (!btn)
			return;

		btn.disabled = !!busy;
		btn.textContent = text;
	},

	handleUpdate: function(ev) {
		var self = this;

		this.setBusy(this.updateBtn, true, _('正在更新…'));

		return Promise.resolve(callGeoUpdate(true)).then(function(res) {
			var updated = toArray(res && res.updated);
			var errors = toArray(res && res.errors);

			/* 异步触发（当前实现）：脚本在后台跑，完成后自己 ubus call geo_reload，
			 * 这里绝不能再补一次重下发，否则会连做两次。 */
			if (res && res.started === true && !errors.length) {
				self.notify(_('已开始后台更新 GEO 数据（完成后自动重下发）'), 'info');
				return self.refreshStatus();
			}

			if (errors.length || (res && res.ok === false)) {
				self.notify(_('GEO 数据更新有错误') + '：' +
					(errors.length ? errors.join('；') : _('未知原因')), 'danger');
				return null;
			}

			/* 同步路径（将来若改回同步实现时仍可用）：updated 为空表示数据源没变 */
			if (updated.length)
				self.notify(_('GEO 数据已更新') + '：' + updated.join(', '), 'info');
			else
				self.notify(_('数据源没有变化，无需重新下发'), 'info');

			if (updated.length)
				return safe(callGeoReload(), null);

			return null;
		}).catch(function(err) {
			self.notify(_('更新失败：') + errText(err), 'danger');
		}).then(function() {
			/* 按钮状态由 updateStatusView 按 geo_status.busy 决定（后台更新时保持「后台更新中…」） */
			self.setBusy(self.updateBtn, false, _('立即更新'));
			return self.refreshStatus();
		});
	},

	handleReload: function(ev) {
		var self = this;

		this.setBusy(this.reloadBtn, true, _('正在下发…'));

		return safe(callGeoReload(), null).then(function(res) {
			if (res && res.ok === false)
				self.notify(_('重新下发失败：GEO 数据可能还没生成'), 'danger');
			else
				self.notify(_('已按当前 GEO 数据重新下发数据面'), 'info');
		}).catch(function(err) {
			self.flash(_('重新下发失败：') + errText(err), 'danger');
		}).then(function() {
			self.setBusy(self.reloadBtn, false, _('重新下发数据面'));
			return self.refreshStatus();
		});
	},

	/* -------------------------------------------------------------- */
	/* 保存 / 应用                                                     */
	/* -------------------------------------------------------------- */

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			return uci.save();
		}).then(function() {
			self.notify(_('GEO 库设置已保存，点击「保存并应用」后生效'), 'info');
		}).catch(function(err) {
			self.notify(_('保存失败：') + errText(err), 'danger');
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
			return safe(callReconfigure(), null);
		}).then(function() {
			self.flash(_('GEO 库设置已保存并重新下发'), 'info', true);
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
