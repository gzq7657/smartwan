'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

/*
 * smartwan 日志页：ubus smartwan log（参数 lines）
 *
 * 守护进程把最近 N 行日志（logger -t smartwan 的输出）通过 ubus 暴露，
 * 这里按固定间隔轮询显示。
 */

var callLog = rpc.declare({
	object: 'smartwan',
	method: 'log',
	params: [ 'lines' ],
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
		this.lines = (data && data.lines) || [];
		this.available = (data != null);

		this.logNode = E('pre', { 'class': 'sw-log' }, []);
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
					_('显示守护进程返回的最近日志（logger -t smartwan）。线路上下线、重新下发、策略命中异常等事件都会记录在这里。')
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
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

	refresh: function() {
		var self = this;

		return safe(callLog(this.count), null).then(function(res) {
			self.available = (res != null);
			self.lines = (res && res.lines) || [];
			self.update();
		});
	},

	update: function() {
		var text;

		if (!this.available)
			text = _('无法获取日志：smartwand 可能未运行，或 ubus 对象 smartwan 不可用。');
		else if (!this.lines.length)
			text = _('暂无日志');
		else if (Array.isArray(this.lines))
			text = this.lines.join('\n');
		else
			text = String(this.lines);

		replaceChildren(this.logNode, [ document.createTextNode(text) ]);
		this.logNode.scrollTop = this.logNode.scrollHeight;

		replaceChildren(this.statusNode, [
			document.createTextNode(_('当前显示') + ' ' + String(this.lines.length || 0) + ' ' + _('行'))
		]);
	}
});
