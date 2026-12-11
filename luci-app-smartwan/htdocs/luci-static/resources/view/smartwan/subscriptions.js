'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require poll';


/*
 * 订阅出口（v3）
 *
 * 数据来源：
 *   /opt/open-box/etc/config.json     sing-box 运行配置（outbounds[].server）
 *   /opt/open-box/etc/mihomo.yaml     mihomo 运行配置（proxies[].server）
 * 守护进程按「订阅名 | 节点名」的 tag 约定归并订阅，并按配置文件 md5 哈希变化
 * （默认 4 小时）或配置文件变化时刷新；本页只读它的运行态并写 UCI 覆盖值。
 *
 * 本页写入：
 *   config openbox 'openbox'          全局开关 / 间隔 / 配置路径
 *   config subscription '<name>'      每个订阅的 IPv4 / IPv6 出口
 *
 * 出口默认值「auto」= 非兜底线路：第一条启用的非 standby 线路；
 * standby 线路只在没有主线路时使用；没有可用线路时回退 main（不干预）。
 */

var callCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

var callReconfigure = rpc.declare({
	object: 'smartwan',
	method: 'reconfigure',
	reject: true
});

var callOpenboxStatus = rpc.declare({
	object: 'smartwan',
	method: 'openbox_status',
	reject: true
});

var callOpenboxSync = rpc.declare({
	object: 'smartwan',
	method: 'openbox_sync',
	params: [ 'force' ],
	reject: true
});

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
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

function fmtDuration(sec) {
	sec = Number(sec) || 0;

	if (sec < 60)
		return sec + ' ' + _('秒');

	var m = Math.floor(sec / 60);
	var h = Math.floor(m / 60);
	var d = Math.floor(h / 24);

	if (d > 0)
		return d + ' ' + _('天') + ' ' + (h % 24) + ' ' + _('小时');

	if (h > 0)
		return h + ' ' + _('小时') + ' ' + (m % 60) + ' ' + _('分');

	return m + ' ' + _('分');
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

function safeApply() {
	return uci.changes().then(function(changes) {
		var dirty = changes && changes.smartwan && changes.smartwan.length;

		if (!dirty)
			return true;

		return callCommit('smartwan').then(function() {
			uci.unload('smartwan');
			return uci.load('smartwan');
		}).then(function() {
			document.dispatchEvent(new CustomEvent('uci-applied'));
		});
	});
}

function errText(err) {
	if (err == null)
		return '';

	if (typeof(err) === 'string')
		return err;

	if (err.message != null)
		return String(err.message);

	return String(err);
}

function safe(promise, fallback) {
	return Promise.resolve(promise).then(function(res) {
		return (res != null) ? res : fallback;
	}).catch(function() {
		return fallback;
	});
}

function toArray(v) {
	if (v == null)
		return [];

	return Array.isArray(v) ? v : [ v ];
}

function lineLabel(status, name) {
	if (name === 'main')
		return _('主路由表（不干预）');

	if (name === 'balance')
		return _('负载均衡（多线调度）');

	var lines = toArray(status && status.lines);

	for (var i = 0; i < lines.length; i++)
		if (lines[i].name === name)
			return (lines[i].label || lines[i].name) + ' (' + lines[i].name + ')';

	return name || '-';
}

function subSectionName(sub) {
	if (sub.section)
		return sub.section;

	var base = 'sub_' + String(sub.name || 'x').toLowerCase()
		.replace(/[^a-z0-9]+/g, '_')
		.replace(/^_+|_+$/g, '');

	if (base === 'sub_')
		base = 'sub_x';

	var n = 1;
	var name = base.slice(0, 40);

	while (uci.get('smartwan', name) != null) {
		n++;
		name = base.slice(0, 36) + '_' + n;
	}

	return name;
}

function lineSelect(sub, fam, status) {
	var value = (fam === 'ipv6') ? sub.line6 : sub.line4;
	var lines = toArray(status && status.lines);
	var sel = E('select', {
		'class': 'cbi-input-select sw-sub-line',
		'data-sub': sub.name,
		'data-fam': fam
	});

	/* 默认「不设置」：该地址族不生成订阅策略，完全不干扰既有部署 */
	sel.appendChild(E('option', { 'value': '' }, [
		_('不设置')
	]));

	sel.appendChild(E('option', { 'value': 'auto' }, [
		_('自动（非兜底线路）')
	]));

	sel.appendChild(E('option', { 'value': 'balance' }, [
		_('负载均衡（多线调度）')
	]));

	sel.appendChild(E('option', { 'value': 'main' }, [
		_('主路由表（不干预）')
	]));

	for (var i = 0; i < lines.length; i++) {
		var l = lines[i];

		if (l.enabled !== true)
			continue;

		if (l.family !== 'both'
		    && ((fam === 'ipv4' && l.family !== 'ipv4')
		        || (fam === 'ipv6' && l.family !== 'ipv6')))
			continue;

		sel.appendChild(E('option', { 'value': l.name }, [
			_('线路') + ' ' + (l.label || l.name) + ' (' + l.name + ')'
		]));
	}

	var found = false;

	for (var k = 0; k < sel.options.length; k++)
		if (sel.options[k].value === value)
			found = true;

	if (!found) {
		sel.value = '';

		if (fam === 'ipv6')
			sub.line6 = 'auto';
		else
			sub.line4 = 'auto';
	}
	else {
		sel.value = value;
	}

	sel.addEventListener('change', function(ev) {
		if (fam === 'ipv6')
			sub.line6 = ev.target.value;
		else
			sub.line4 = ev.target.value;
	});

	return sel;
}

function buildSubsTable(status) {
	var subs = toArray(status && status.subscriptions);
	var wrap = E('div', { 'class': 'sw-subs' });
	var actions = E('div', { 'class': 'sw-actions' }, [
		E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				ev.preventDefault();
				ui.showModal(_('正在读取 Open-Box 配置…'), [
					E('p', { 'class': 'spinning' }, [ _('请稍候') ])
				]);

				return callOpenboxSync(true).then(function() {
					window.location.reload();
				}).catch(function(err) {
					ui.hideModal();
					ui.addNotification(null, E('p', {}, [
						_('读取失败') + '：' + errText(err)
					]), 'danger');
				});
			}
		}, [ _('立即读取 OpenBox') ]),

		E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				ev.preventDefault();
				window.location.reload();
				return false;
			}
		}, [ _('刷新页面') ])
	]);

	wrap.appendChild(actions);

	if (!status || status.enabled !== true) {
		wrap.appendChild(E('div', { 'class': 'alert-message warning' }, [
			_('订阅出口尚未启用：在上方打开「启用订阅出口」并保存后，才会定时读取 Open-Box 订阅并生成策略路由。')
		]));
	}
	else if (status.state !== true) {
		wrap.appendChild(E('div', { 'class': 'alert-message warning' }, [
			_('还没有读取到订阅：点「立即读取 OpenBox」或检查上方配置路径是否正确。')
		]));
	}

	if (subs.length === 0) {
		wrap.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
			_('没有订阅。请确认 Open-Box 已安装、已添加订阅并至少部署过一次（生成 /opt/open-box/etc/config.json）。')
		]));

		return wrap;
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('订阅（策略名）') ]),
			E('th', { 'class': 'th' }, [ _('默认出口') ]),
			E('th', { 'class': 'th' }, [ _('IPv4 出口') ]),
			E('th', { 'class': 'th' }, [ _('IPv6 出口') ]),
			E('th', { 'class': 'th' }, [ _('启用') ])
		])
	];

	for (var i = 0; i < subs.length; i++) {
		var sub = subs[i];

		var chk = E('input', {
			'type': 'checkbox',
			'checked': (sub.enabled !== false) ? 'checked' : null
		});

		chk.addEventListener('change', function(s, ev) {
			s.enabled = ev.target.checked;
		}.bind(null, sub));

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [
				E('strong', {}, [ sub.name ]),
				E('br'),
				E('small', {}, [
					_('节点') + ' ' + sub.nodes
					+ ' / ' + _('域名') + ' ' + sub.domains
					+ ' / IPv4 ' + sub.ipv4
					+ ' / IPv6 ' + sub.ipv6
				])
			]),
			E('td', { 'class': 'td' }, [
				E('small', {}, [
					_('IPv4 默认') + '：' + lineLabel(status, sub.default_line4),
					E('br'),
					_('IPv6 默认') + '：' + lineLabel(status, sub.default_line6)
				])
			]),
			E('td', { 'class': 'td' }, [ lineSelect(sub, 'ipv4', status) ]),
			E('td', { 'class': 'td' }, [ lineSelect(sub, 'ipv6', status) ]),
			E('td', { 'class': 'td' }, [ chk ])
		]));
	}

	wrap.appendChild(E('table', { 'class': 'table sw-subs-table' }, rows));

	if (status.errors && status.errors.length) {
		wrap.appendChild(E('div', { 'class': 'alert-message warning' }, [
			_('最近一次读取的错误') + '：' + status.errors.join('；')
		]));
	}

	if (status.stats && (status.stats.skipped > 0 || status.stats.truncated > 0)) {
		var why = toArray(status.stats.skip_reason).join('；');

		wrap.appendChild(E('div', { 'class': 'alert-message notice' }, [
			_('部分服务器地址已跳过或截断') + '：'
			+ _('跳过') + ' ' + status.stats.skipped
			+ ' / ' + _('截断') + ' ' + status.stats.truncated
			+ (why ? '（' + why + '）' : '')
		]));
	}

	return wrap;
}

return view.extend({
	load: function() {
		loadCSS();

		return Promise.all([
			uci.load('smartwan'),
			safe(callOpenboxStatus(), null),
			safe(callStatus(), null)
		]).then(function(res) {
			this.status = res[1] || null;
			this.proc = res[2] || null;

			return true;
		}.bind(this));
	},

	render: function() {
		var m, s, o;
		var self = this;

		m = new form.Map('smartwan', _('订阅出口'),
			_('定时读取 Open-Box 的全部订阅（默认每 4 小时，可修改），把每个订阅内的所有服务器地址'
			  + '（域名 / IPv4 / IPv6）自动加入同名策略路由，并为 IPv4、IPv6 分别选择出口线路。'
			  + '默认出口是「非兜底线路」：第一条启用的非备用（非 standby）线路。'));

		s = m.section(form.NamedSection, 'openbox', 'openbox', _('读取设置'),
			_('只读 Open-Box 生成的运行配置，不修改 /opt/open-box 下的任何文件。'
			  + '节点归属按 Open-Box 的「订阅名 | 节点名」命名约定识别。'));
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('启用订阅出口'),
			_('启用后：监测 Open-Box 配置文件的 md5 哈希，哈希与上次不一致（或首次无记录）时'
			  + '重新读取订阅配置。关闭后不生成任何订阅策略。'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.Value, 'config', _('sing-box 运行配置'),
			_('默认 /opt/open-box/etc/config.json；从 outbounds[].server 读取节点地址。'));
		o.placeholder = '/opt/open-box/etc/config.json';
		o.rmempty = true;

		o = s.option(form.Value, 'yaml', _('mihomo 运行配置'),
			_('默认 /opt/open-box/etc/mihomo.yaml；sing-box 配置不存在或节点更少时用它。'));
		o.placeholder = '/opt/open-box/etc/mihomo.yaml';
		o.rmempty = true;

		o = s.option(form.Flag, 'auto_policy', _('自动生成订阅策略路由'),
			_('为每个订阅生成 v4/v6 两条策略（显示名 = 订阅名），并把订阅内所有服务器地址'
			  + '加入对应策略。关闭后本页仍可查看订阅，但不会下发规则。'));
		o.default = o.enabled;
		o.rmempty = false;

		this.map = m;

		/*
		 * 订阅表格不能塞进 form.DummyValue：DummyValue.textvalue() 只接受字符串，
		 * 返回 DOM 节点会被渲染成 "null"（真机就是这样）。
		 * 所以改成页面里的独立节点，表单只负责全局读取设置。
		 */
		this.procNode = E('div', { 'class': 'cbi-section' }, []);
		this.subsNode = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('订阅与出口') ]),
			buildSubsTable(this.status)
		]);

		this.updateProcView();

		/* 内核进程状态变化很快（更新/重启），5 秒刷一次 */
		poll.add(function() {
			return safe(callStatus(), null).then(function(res) {
				if (res) {
					self.proc = res;
					self.updateProcView();
				}
			});
		}, 5);

		return Promise.resolve(m.render()).then(function(formNode) {
			return E('div', {}, [ formNode, self.procNode, self.subsNode ]);
		});
	},

	/* -------------------------------------------------------------- */
	/* Open-Box 内核进程 / 出口绑定自愈服务状态                        */
	/* -------------------------------------------------------------- */

	updateProcView: function() {
		if (!this.procNode)
			return;

		var p = (this.proc && this.proc.openbox_proc) || null;
		var nodes = [];

		if (!p) {
			replaceChildren(this.procNode, []);
			return;
		}

		var kernel = p.kernel ? String(p.kernel) : '';
		var phase = p.phase ? String(p.phase) : '';
		var pid = p.pid ? String(p.pid) : '';
		var uptime = (p.uptime != null) ? Number(p.uptime) : null;
		var left = (p.settle_left != null) ? Number(p.settle_left) : null;
		var fixed = (p.fixed != null) ? Number(p.fixed) : 0;
		var svc = (p.service === true);
		var en = (p.enabled !== false);

		var phaseText = _('未知'), phaseColor = 'inherit';

		if (!kernel) {
			phaseText = _('内核未运行（面板正在更新/重启，或未启用代理）');
			phaseColor = '#9e9e9e';
		}
		else if (phase === 'settling') {
			phaseText = _('内核刚启动/重启，等待稳定') + ((left != null && left > 0) ? '（还需 ' + left + ' 秒）' : '');
			phaseColor = '#ff9800';
		}
		else if (phase === 'fixing') {
			phaseText = _('正在修正出口绑定并重启内核…');
			phaseColor = '#2196f3';
		}
		else if (phase === 'ok') {
			phaseText = _('出口绑定已关闭（策略路由对代理出站生效）');
			phaseColor = '#2e7d32';
		}
		else if (phase === 'disabled') {
			phaseText = _('自愈服务已停用');
			phaseColor = '#9e9e9e';
		}

		var rows = [];

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('当前内核') ]),
			E('td', { 'class': 'td' }, [ E('code', {}, [ kernel || '—' ]) ])
		]));
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('进程 PID') ]),
			E('td', { 'class': 'td' }, [ E('code', {}, [ pid || '—' ]) ])
		]));
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('已运行') ]),
			E('td', { 'class': 'td' }, [ (uptime != null && uptime > 0) ? fmtDuration(uptime) : '—' ])
		]));
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('状态') ]),
			E('td', { 'class': 'td' }, [
				E('span', { 'style': 'color:' + phaseColor + ';font-weight:600;' }, [ phaseText ])
			])
		]));
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('自愈服务') ]),
			E('td', { 'class': 'td' }, [
				en
					? (svc
						? E('span', { 'style': 'color:#2e7d32;' }, [ _('运行中') ])
						: E('span', { 'style': 'color:#c62828;' }, [ _('已启用但进程不在（检查 /etc/init.d/openbox-detach-iface）') ]))
					: E('span', { 'style': 'opacity:.6;' }, [ _('已停用（开关在「策略路由」页的「代理兼容设置」）') ])
			])
		]));
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ _('累计修正次数') ]),
			E('td', { 'class': 'td' }, [ String(fixed) ])
		]));

		nodes.push(E('h3', {}, [ _('Open-Box 内核进程') ]));
		nodes.push(E('div', { 'class': 'cbi-section-descr' }, [
			_('Open-Box 更新频繁，每次更新/保存都会重新生成配置并把「自动检测出口网卡」写回开启，'
			  + '这会让本插件的策略路由对代理出站失效。自愈服务会盯住内核 PID，等它稳定后再修正，'
			  + '不会在更新过程中打断面板。这里可以看到它当前在做什么。')
		]));
		nodes.push(E('table', { 'class': 'table' }, rows));

		replaceChildren(this.procNode, nodes);
	},

	/* 把表格里的订阅出口写回 config subscription 段 */
	saveSubs: function() {
		var status = this.status;
		var subs = toArray(status && status.subscriptions);

		if (subs.length === 0)
			return;

		var existing = {};

		uci.sections('smartwan', 'subscription', function(section, name) {
			var nm = uci.get('smartwan', name, 'name');

			if (nm)
				existing[nm] = name;
		});

		for (var i = 0; i < subs.length; i++) {
			var sub = subs[i];

			/* 全默认（两个出口都没设置、且启用）→ 不建段，避免刷一堆无意义的 uci 段 */
			var untouched = (!sub.line4 || sub.line4 === '')
			                && (!sub.line6 || sub.line6 === '')
			                && (sub.enabled !== false);

			if (existing[sub.name]) {
				/* 已有段：哪怕改成「不设置」也要更新（清空出口），但不删段（删了会丢 section） */
				sub.section = existing[sub.name];
			}
			else if (untouched) {
				continue;
			}
			else {
				sub.section = subSectionName(sub);
				uci.add('smartwan', 'subscription', sub.section);
				uci.set('smartwan', sub.section, 'managed', 'luci');
			}

			uci.set('smartwan', sub.section, 'name', sub.name);

			if (sub.line4 && sub.line4 !== '')
				uci.set('smartwan', sub.section, 'line4', sub.line4);
			else
				uci.unset('smartwan', sub.section, 'line4');

			if (sub.line6 && sub.line6 !== '')
				uci.set('smartwan', sub.section, 'line6', sub.line6);
			else
				uci.unset('smartwan', sub.section, 'line6');

			uci.set('smartwan', sub.section, 'enabled', (sub.enabled === false) ? '0' : '1');
		}
	},

	handleSave: function(ev) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			self.saveSubs();
			return uci.save();
		}).then(function() {
			ui.addNotification(null, E('p', {}, [
				_('订阅出口设置已保存，点「保存并应用」后重新下发')
			]), 'info');
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, [
				_('保存失败') + '：' + errText(err)
			]), 'danger');
		});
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

	handleSaveApply: function(ev, mode) {
		var self = this;

		if (!this.map)
			return Promise.resolve();

		return Promise.resolve(this.map.save()).then(function() {
			self.saveSubs();
			return uci.save();
		}).then(function() {
			return safeApply();
		}).then(function() {
			/* 设置里的路径/开关变化后立刻读一次，确保表格与策略同步 */
			return safe(callOpenboxSync(true), null);
		}).then(function(st) {
			self.status = st || self.status;

			return callReconfigure();
		}).then(function() {
			self.flash(_('订阅出口设置已保存并重新下发'), 'info', true);
		}).catch(function(err) {
			self.flash(_('保存或应用失败') + '：' + errText(err), 'danger');
		});
	},

	handleReset: function(ev) {
		if (this.map)
			return this.map.reset();

		return Promise.resolve();
	}
});
