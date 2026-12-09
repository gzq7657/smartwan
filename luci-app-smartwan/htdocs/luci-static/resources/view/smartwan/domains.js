'use strict';
'require view';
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
 * smartwan 域名分流页
 *
 * 只读汇总各策略上的 dst_domain，并按策略分组显示；
 * 支持把一段文本批量导入（追加/覆盖）到指定策略的 dst_domain 列表。
 *
 * 域名匹配依赖 dnsmasq 的 nftset 支持（dnsmasq-full），
 * 下发流程见 docs/design.md 4.4。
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

function toInt(v, def) {
	var n = parseInt(v, 10);

	return isNaN(n) ? def : n;
}

function toArray(v) {
	if (v == null)
		return [];

	if (Array.isArray(v))
		return v.slice(0);

	return [ String(v) ];
}

function orderedPolicies() {
	var list = [];

	uci.sections('smartwan', 'policy', function(section, name) {
		list.push({
			name: name,
			priority: toInt(section.priority, 100),
			index: toInt(section['.index'], 0),
			label: section.label || '',
			target: section.target || 'balance',
			domains: toArray(section.dst_domain)
		});
	});

	list.sort(function(a, b) {
		if (a.priority != b.priority)
			return a.priority - b.priority;

		return a.index - b.index;
	});

	return list;
}

/* 把粘贴的文本切成域名列表，过滤非法项 */
function parseDomains(text) {
	var raw = String(text || '').split(/[\s,;、]+/);
	var valid = [];
	var invalid = [];
	var seen = {};

	for (var i = 0; i < raw.length; i++) {
		var token = raw[i].replace(/^\s+|\s+$/g, '');

		if (!token)
			continue;

		var lower = token.toLowerCase();

		if (seen[lower])
			continue;

		if (!/^[A-Za-z0-9*.][A-Za-z0-9*._-]*$/.test(token) || token.length > 253 || token.indexOf('.') < 0) {
			invalid.push(token);
			continue;
		}

		seen[lower] = true;
		valid.push(lower);
	}

	return { valid: valid, invalid: invalid };
}

return view.extend({
	load: function() {
		loadCSS();

		return uci.load('smartwan');
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	render: function() {
		var self = this;

		this.summaryNode = E('div', {}, []);
		this.updateSummary();

		this.select = E('select', { 'class': 'cbi-input-select' }, []);
		this.textarea = E('textarea', {
			'class': 'cbi-input-textarea sw-import-text',
			'rows': '8',
			'placeholder': _('每行一个域名，也可以用空格或逗号分隔；例如：example.com / www.example.com / netflix.com')
		}, []);

		var actions = E('div', { 'class': 'sw-actions' }, [
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-apply',
				'click': function(ev) {
					return self.importDomains(true);
				}
			}, [ _('追加导入') ]),
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) {
					return self.importDomains(false);
				}
			}, [ _('覆盖导入') ]),
			E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-reset',
				'click': function(ev) {
					return self.clearSelected();
				}
			}, [ _('清空该策略的域名') ])
		]);

		this.updateSelect();

		return E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('域名分流') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('这里汇总所有策略上的目的域名（dst_domain），并按策略分组显示。域名分流依赖 dnsmasq 的 nftset 支持（需要安装 dnsmasq-full），否则域名规则只会被忽略。')
				]),
				this.summaryNode
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('批量导入') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('把域名列表粘贴到下面的文本框，选择目标策略后点击「追加导入」或「覆盖导入」。导入后会自动保存配置并重新下发。')
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('目标策略') ]),
					E('div', { 'class': 'cbi-value-field' }, [
						this.select,
						E('div', { 'class': 'cbi-value-description' }, [
							_('选择要写入 dst_domain 的策略。')
						])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ _('域名列表') ]),
					E('div', { 'class': 'cbi-value-field' }, [ this.textarea ])
				]),
				actions
			])
		]);
	},

	/* --------------------------------------------------------------- */
	/* 汇总                                                            */
	/* --------------------------------------------------------------- */

	updateSummary: function() {
		var list = orderedPolicies();
		var total = 0;
		var nodes = [];

		for (var i = 0; i < list.length; i++)
			total += list[i].domains.length;

		nodes.push(E('div', { 'class': 'alert-message' }, [
			_('共有') + ' ' + String(total) + ' ' + _('条域名规则，分布在') + ' ' +
			String(list.length) + ' ' + _('个策略中。')
		]));

		if (!total) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('还没有配置任何域名。请在下方批量导入，或到「策略路由」页给某个策略添加目的域名。')
			]));
		}

		for (var j = 0; j < list.length; j++) {
			var policy = list[j];

			if (!policy.domains.length)
				continue;

			var chips = [];

			for (var k = 0; k < policy.domains.length; k++) {
				chips.push(E('span', { 'class': 'sw-chip' }, [ String(policy.domains[k]) ]));

				if (k < (policy.domains.length - 1))
					chips.push(document.createTextNode(' '));
			}

			nodes.push(E('div', { 'class': 'cbi-section sw-domain-group' }, [
				E('h4', {}, [
					(policy.label ? policy.label + ' (' + policy.name + ')' : policy.name) +
					'  →  ' + String(policy.target)
				]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('优先级') + ' ' + String(policy.priority) + ' · ' +
					String(policy.domains.length) + ' ' + _('条域名')
				]),
				E('div', { 'class': 'sw-chips' }, chips)
			]));
		}

		replaceChildren(this.summaryNode, nodes);
	},

	updateSelect: function() {
		if (!this.select)
			return;

		var list = orderedPolicies();
		var options = [];

		for (var i = 0; i < list.length; i++) {
			var text = (list[i].label ? list[i].label + ' (' + list[i].name + ')' : list[i].name) +
				' · ' + _('优先级') + ' ' + String(list[i].priority) +
				' · ' + String(list[i].domains.length) + ' ' + _('条域名');

			options.push(E('option', { 'value': list[i].name }, [ text ]));
		}

		if (!options.length)
			options.push(E('option', { 'value': '' }, [ _('还没有任何策略，请先在「策略路由」页添加') ]));

		replaceChildren(this.select, options);
	},

	/* --------------------------------------------------------------- */
	/* 写入                                                            */
	/* --------------------------------------------------------------- */

	selectedPolicy: function() {
		return this.select ? String(this.select.value || '') : '';
	},

	notify: function(msg, type) {
		ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
	},

	commit: function() {
		return uci.save().then(function() {
			return safeApply();
		}).then(function() {
			return safe(callReconfigure(), null);
		});
	},

	importDomains: function(append) {
		var self = this;
		var name = this.selectedPolicy();

		if (!name) {
			this.notify(_('请先选择目标策略'), 'warning');
			return Promise.resolve();
		}

		if (uci.get('smartwan', name) == null) {
			this.notify(_('目标策略不存在'), 'warning');
			return Promise.resolve();
		}

		var parsed = parseDomains(this.textarea ? this.textarea.value : '');
		var list = append ? toArray(uci.get('smartwan', name, 'dst_domain')) : [];
		var have = {};

		for (var i = 0; i < list.length; i++)
			have[String(list[i]).toLowerCase()] = true;

		var added = 0;

		for (var j = 0; j < parsed.valid.length; j++) {
			if (have[parsed.valid[j]])
				continue;

			have[parsed.valid[j]] = true;
			list.push(parsed.valid[j]);
			added++;
		}

		if (!parsed.valid.length) {
			this.notify(_('没有解析到合法域名'), 'warning');
			return Promise.resolve();
		}

		uci.set('smartwan', name, 'dst_domain', list.length ? list : null);

		return this.commit().then(function() {
			if (self.textarea)
				self.textarea.value = '';

			self.updateSummary();
			self.updateSelect();

			self.notify(_('已导入') + ' ' + String(added) + ' ' + _('条域名，并重新下发'), 'info');

			if (parsed.invalid.length)
				self.notify(_('以下内容不是合法域名，已跳过：') + ' ' + parsed.invalid.join(' '), 'warning');
		}).catch(function(err) {
			self.notify(_('导入失败：') + errText(err), 'danger');
		});
	},

	clearSelected: function() {
		var self = this;
		var name = this.selectedPolicy();

		if (!name || uci.get('smartwan', name) == null) {
			this.notify(_('请先选择目标策略'), 'warning');
			return Promise.resolve();
		}

		uci.set('smartwan', name, 'dst_domain', null);

		return this.commit().then(function() {
			self.updateSummary();
			self.updateSelect();
			self.notify(_('已清空该策略的域名'), 'info');
		}).catch(function(err) {
			self.notify(_('清空失败：') + errText(err), 'danger');
		});
	}
});
