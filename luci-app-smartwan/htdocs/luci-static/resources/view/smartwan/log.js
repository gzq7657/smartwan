'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

/*
 * smartwan 日志页
 *
 * 守护进程给每条日志打了分类（run/balance/policy/health/geo/dns），文本里也带 [运行]/[负载]/[策略]…
 * 这里提供分类筛选：全部 / 错误 / 插件运行 / 负载均衡 / 策略路由 / 健康探测 / GEO / 解析。
 * 「错误」是跨分类视图（warn/err/crit…），方便一眼看出问题。
 *
 * 筛选在前端做：ubus 方法的入参只声明了 lines（多声明一个字符串参数会让整次调用
 * 被 ubus 以 Invalid argument 拒掉），所以这里一次取回全部条目再本地筛选。
 */

var callLog = rpc.declare({
	object: 'smartwan',
	method: 'log',
	params: [ 'lines' ],
	reject: true
});

var CATS = [
	{ id: 'all', label: '全部' },
	{ id: 'error', label: '错误' },
	{ id: 'run', label: '插件运行' },
	{ id: 'balance', label: '负载均衡' },
	{ id: 'policy', label: '策略路由' },
	{ id: 'health', label: '健康探测' },
	{ id: 'geo', label: 'GEO' },
	{ id: 'dns', label: '解析' }
];

var ERR_LEVELS = { err: 1, error: 1, warn: 1, crit: 1, alert: 1, emerg: 1 };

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

function safe(promise, fallback) {
	return promise.then(function(res) {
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

function catLabel(id) {
	for (var i = 0; i < CATS.length; i++)
		if (CATS[i].id === id)
			return _(CATS[i].label);

	return id;
}

/* 前端筛选：前端做可以避免 ubus 入参类型问题，也省一次往返 */
function matchEntry(e, want) {
	if (!want || want === 'all')
		return true;

	if (want === 'error')
		return !!ERR_LEVELS[String(e.level)];

	return ((e.cat || 'run') === want);
}

function entryColor(level, cat) {
	if (ERR_LEVELS[String(level)])
		return (level === 'warn') ? '#ef6c00' : '#c62828';

	switch (cat) {
	case 'balance':
		return '#1565c0';

	case 'policy':
		return '#6a1b9a';

	case 'health':
		return '#00838f';

	case 'geo':
		return '#2e7d32';

	case 'dns':
		return '#00695c';

	default:
		return '';
	}
}

return view.extend({
	load: function() {
		loadCSS();

		return safe(callLog(200), null);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	render: function(data) {
		var self = this;

		this.count = 200;
		this.filter = 'all';
		this.allEntries = [];
		this.entries = [];
		this.counts = {};
		this.available = (data != null);

		this.apply(data);

		this.logNode = E('div', { 'class': 'sw-log', 'style': 'font-family:monospace;font-size:92%;'
			+ 'max-height:60vh;overflow:auto;background:#111;color:#e0e0e0;padding:8px;border-radius:4px;' }, []);
		this.statusNode = E('span', { 'class': 'cbi-value-description' }, []);

		this.countSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '100' }, [ '100' ]),
			E('option', { 'value': '200', 'selected': 'selected' }, [ '200' ]),
			E('option', { 'value': '500' }, [ '500' ]),
			E('option', { 'value': '1000' }, [ '1000' ])
		]);

		this.countSelect.addEventListener('change', function() {
			self.count = parseInt(self.countSelect.value, 10) || 200;
			return self.refresh();
		});

		this.catSelect = E('select', { 'class': 'cbi-input-select' }, CATS.map(function(c) {
			return E('option', { 'value': c.id, 'selected': (c.id === 'all') ? 'selected' : null }, [ _(c.label) ]);
		}));

		this.catSelect.addEventListener('change', function() {
			self.filter = self.catSelect.value || 'all';
			self.pick();

			return null;
		});

		var autoBox = E('input', {
			'type': 'checkbox',
			'checked': 'checked',
			'id': 'sw-log-autorefresh'
		});

		autoBox.addEventListener('change', function() {
			if (autoBox.checked)
				poll.start();
			else
				poll.stop();
		});

		this.update();

		poll.add(function() {
			return self.refresh();
		}, 5);

		return E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('运行日志') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('日志按类别分开记录：插件运行、负载均衡（选线与线路上下线）、策略路由（分流规则与命中）、健康探测、GEO 数据、域名解析（自建解析的成功与失败）。'
					  + '「错误」是跨类别的 warn/err 汇总视图。线路上下线、重新下发、策略命中等事件都会记录在这里。')
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'sw-log-cat' }, [ _('日志类别') ]),
					E('div', { 'class': 'cbi-value-field' }, [ this.catSelect ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'sw-log-lines' }, [ _('显示行数') ]),
					E('div', { 'class': 'cbi-value-field' }, [
						this.countSelect,
						' ',
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-neutral',
							'click': function(ev) {
								return self.refresh();
							}
						}, [ _('立即刷新') ])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'sw-log-autorefresh' }, [ _('自动刷新（5 秒）') ]),
					E('div', { 'class': 'cbi-value-field' }, [ autoBox ])
				]),
				this.statusNode,
				this.logNode
			])
		]);
	},

	/* 收下一份服务端结果：保留全量条目、当前筛选结果与统计 */
	apply: function(res) {
		this.available = (res != null);
		this.allEntries = (res && res.entries) || [];
		this.counts = (res && res.counts) || {};
		this.pick();
	},

	pick: function() {
		var out = [];

		for (var i = 0; i < this.allEntries.length; i++) {
			var e = this.allEntries[i];

			if (matchEntry(e, this.filter))
				out.push(e);
		}

		this.entries = out;
		this.update();
	},

	refresh: function() {
		var self = this;

		return safe(callLog(this.count), null).then(function(res) {
			self.apply(res);

			return null;
		});
	},

	update: function() {
		if (!this.available) {
			replaceChildren(this.logNode, [
				E('div', { 'style': 'color:#ff8a80' }, [
					_('无法获取日志：smartwand 可能未运行，或 ubus 对象 smartwan 不可用。')
				])
			]);
			return;
		}

		if (!this.entries.length) {
			replaceChildren(this.logNode, [
				E('div', { 'style': 'color:#9e9e9e' }, [ _('暂无该类日志') ])
			]);
		}
		else {
			var rows = [];

			for (var i = 0; i < this.entries.length; i++) {
				var e = this.entries[i];
				var color = entryColor(e.level, e.cat);

				rows.push(E('div', { 'style': 'white-space:pre-wrap;' + (color ? 'color:' + color : '') }, [
					E('span', { 'style': 'color:#616161;' }, [ (e.t ? e.t + ' ' : '') ]),
					E('span', { 'style': 'color:#9e9e9e;' }, [ '[' + catLabel(e.cat) + '] ' ]),
					E('span', {}, [ String(e.msg == null ? '' : e.msg) ])
				]));
			}

			replaceChildren(this.logNode, rows);
		}

		this.logNode.scrollTop = this.logNode.scrollHeight;

		var c = this.counts || {};
		var parts = [
			_('当前显示') + ' ' + String(this.entries.length || 0) + ' ' + _('行'),
			_('共') + ' ' + String(c.run || 0) + ' ' + _('运行'),
			String(c.balance || 0) + ' ' + _('负载均衡'),
			String(c.policy || 0) + ' ' + _('策略路由'),
			String(c.health || 0) + ' ' + _('健康'),
			String(c.geo || 0) + ' GEO',
			String(c.dns || 0) + ' ' + _('解析'),
			String(c.error || 0) + ' ' + _('错误/告警')
		];

		replaceChildren(this.statusNode, [ document.createTextNode(parts.join(' · ')) ]);
	}
});
