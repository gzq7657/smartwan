'use strict';
'require view';
'require rpc';
'require ui';

/*
 * smartwan 工具与诊断页（docs/design-v2.md 第 4 / 5 / 6 节）
 *
 *   ubus smartwan snapshots  -> { list:[{ts, reason, size}], latest }
 *   ubus smartwan snapshot    -> { ok, ts }       创建快照（reason 可选）
 *   ubus smartwan rollback    -> { ok, ts, restored }   回滚到指定快照
 *   ubus smartwan diag        -> { text }         纯文本诊断（nft 表 / ip rule / conntrack / 日志 / GEO / 快照）
 *   ubus smartwan status      -> applied.nft / applied.route，用于显示 nft -c 预检与应用结论
 *
 * 本页只读 + 两个危险操作（创建/回滚），因此不提供 uci 保存按钮。
 * 诊断文本用 textarea 展示并支持「复制」，不依赖额外的下载接口。
 */

var callSnapshots = rpc.declare({
	object: 'smartwan',
	method: 'snapshots',
	reject: true
});

var callSnapshot = rpc.declare({
	object: 'smartwan',
	method: 'snapshot',
	params: [ 'reason' ],
	reject: true
});

var callRollback = rpc.declare({
	object: 'smartwan',
	method: 'rollback',
	params: [ 'ts' ],
	reject: true
});

var callResetConfig = rpc.declare({
	object: 'smartwan',
	method: 'reset_config',
	reject: true
});

var callDiag = rpc.declare({
	object: 'smartwan',
	method: 'diag',
	reject: true
});

var callStatus = rpc.declare({
	object: 'smartwan',
	method: 'status',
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

	if (typeof(err) === 'string')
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

function replaceChildren(node, children) {
	if (!node)
		return;

	while (node.firstChild)
		node.removeChild(node.firstChild);

	for (var i = 0; i < children.length; i++)
		if (children[i] != null)
			node.appendChild(children[i]);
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

	var ms = (n > 0 && n < 1e11) ? n * 1000 : n;
	var d = new Date(ms);

	if (isNaN(d.getTime()))
		return String(v);

	return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
		' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

function fmtBytes(v) {
	if (v == null || v === '')
		return '—';

	var units = [ 'B', 'KB', 'MB', 'GB' ];
	var n = Number(v);

	if (isNaN(n))
		return String(v);

	var i = 0;

	while (n >= 1024 && i < (units.length - 1)) {
		n = n / 1024;
		i++;
	}

	return n.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
}

/* ------------------------------------------------------------------ */
/* 页面                                                                */
/* ------------------------------------------------------------------ */

return view.extend({
	/* 本页没有 uci 表单，隐藏保存/应用/重置按钮 */
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		loadCSS();

		return Promise.all([
			safe(callSnapshots(), null),
			safe(callDiag(), null),
			safe(callStatus(), null)
		]);
	},

	render: function(data) {
		var self = this;

		this.snapshots = (data && data[0]) || null;
		this.diag = (data && data[1]) || null;
		this.status = (data && data[2]) || null;

		this.snapshotNode = E('div', {}, []);
		this.diagStatusNode = E('div', {}, []);
		this.diagNode = E('textarea', {
			'class': 'cbi-input-textarea sw-log',
			'rows': '26',
			'spellcheck': 'false',
			'wrap': 'off',
			'readonly': 'readonly',
			'style': 'width:100%',
			'placeholder': _('点击「刷新诊断」生成诊断文本')
		}, []);

		this.createBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				return self.handleCreate(ev);
			}
		}, [ _('创建快照') ]);

		this.preRollbackBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-reset',
			'click': function(ev) {
				return self.handleRollbackPrevious(ev);
			}
		}, [ _('回滚到上一个快照') ]);

		this.refreshListBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				return self.refreshSnapshots();
			}
		}, [ _('刷新快照列表') ]);

		this.copyBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'click': function(ev) {
				return self.handleCopy(ev);
			}
		}, [ _('复制诊断文本') ]);

		this.diagBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'click': function(ev) {
				return self.handleDiag(ev);
			}
		}, [ _('刷新诊断') ]);

		this.resetResultNode = E('div', {}, []);

		this.resetBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-negative',
			'click': function(ev) {
				return self.handleResetConfig(ev);
			}
		}, [ _('恢复默认配置') ]);

		this.updateSnapshotView();
		this.updateDiagView();

		/* 后台生成中则自动轮询，直到拿到诊断文本 */
		if (this.diag && this.diag.generating === true) {
			this.diagPolling = true;
			this.pollDiag();
		}

		return E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, [ _('工具与诊断') ]),
				E('div', { 'class': 'cbi-map-descr' }, [
					_('快照保存在 /etc/smartwan/snapshots/<时间戳>/，包含 uci 配置、dhcp 的 ipset 段、nft 规则集与应用记录。回滚会同时恢复配置与数据面。')
				]),
				this.diagStatusNode
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('快照与回滚') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('快照就是一份配置备份（含 uci 配置、ipset 段、nft 规则集）：「创建快照」＝备份当前配置，「回滚」＝从某份快照还原配置与数据面。每次重新下发前守护进程会自动创建一份，也可以手动创建。回滚前会二次确认。')
				]),
				this.snapshotNode,
				E('div', { 'class': 'sw-actions' }, [
					this.createBtn,
					this.preRollbackBtn,
					this.refreshListBtn
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('诊断信息') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('诊断文本包含 nft 表、ip rule/route、conntrack 统计、守护进程日志尾、GEO 库状态与快照列表；把这个内容贴到问题反馈里即可。')
				]),
				this.diagNode,
				E('div', { 'class': 'sw-actions' }, [
					this.diagBtn,
					this.copyBtn
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('危险操作') ]),
				E('div', { 'class': 'cbi-section-descr' }, [
					_('「恢复默认配置」会把 /etc/config/smartwan 整体换回出厂默认值 —— 线路、负载、策略、'
					  + '域名分流、订阅出口、GEO、代理共存全部重置。操作前会自动备份到 '
					  + '/etc/config/smartwan.bak.&lt;时间戳&gt;，需要时可用文件管理或 SSH 拷回。')
				]),
				E('div', { 'class': 'sw-actions' }, [ this.resetBtn ]),
				this.resetResultNode
			])
		]);
	},

	/* -------------------------------------------------------------- */
	/* 数据面预检结论（来自 ubus status 的 applied 字段）               */
	/* -------------------------------------------------------------- */

	updateDiagStatus: function() {
		var st = this.status;
		var nodes = [];

		if (!st) {
			nodes.push(E('div', { 'class': 'alert-message warning' }, [
				_('无法获取运行状态：smartwand 可能未运行，或 ubus 方法 status 不可用。')
			]));
		}
		else {
			var applied = st.applied || {};
			var ok = !!applied.nft;

			nodes.push(E('div', { 'class': ok ? 'alert-message success' : 'alert-message danger' }, [
				ok ? _('nft 规则集已成功应用（预检通过）') : _('nft 规则集未应用：可能是 nft -c 预检失败，请查看诊断信息或日志')
			]));

			nodes.push(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ _('nft') ]),
					E('td', { 'class': 'td' }, [ applied.nft ? _('已下发') : _('未下发') ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ _('路由规则') ]),
					E('td', { 'class': 'td' }, [ applied.route ? _('已下发') : _('未下发') ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ _('下发代数') ]),
					E('td', { 'class': 'td' }, [ (st.generation != null) ? String(st.generation) : '—' ])
				])
			]));
		}

		replaceChildren(this.diagStatusNode, nodes);
	},

	/* -------------------------------------------------------------- */
	/* 快照列表                                                        */
	/* -------------------------------------------------------------- */

	snapshotList: function() {
		var res = this.snapshots || {};
		var raw = Array.isArray(res) ? res : res.list;
		var list = toArray(raw);
		var out = [];

		for (var i = 0; i < list.length; i++) {
			var item = list[i];

			if (item == null)
				continue;

			if (typeof(item) === 'string' || typeof(item) === 'number')
				item = { ts: item };

			out.push({
				ts: (item.ts != null) ? String(item.ts) : '',
				reason: (item.reason != null && item.reason !== '') ? String(item.reason) : '—',
				size: item.size
			});
		}

		out.sort(function(a, b) {
			return Number(b.ts) - Number(a.ts);
		});

		return out;
	},

	/* 单行快照：单独一个方法，避免循环变量被按钮闭包共享 */
	snapshotRow: function(item) {
		var self = this;

		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ fmtTime(item.ts) ]),
			E('td', { 'class': 'td' }, [ item.reason ]),
			E('td', { 'class': 'td' }, [ fmtBytes(item.size) ]),
			E('td', { 'class': 'td' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-reset',
					'click': function(ev) {
						return self.confirmRollback(item);
					}
				}, [ _('回滚到该快照') ])
			])
		]);
	},

	updateSnapshotView: function() {
		var self = this;
		var list = this.snapshotList();
		var nodes = [];

		if (!list.length) {
			nodes.push(E('div', { 'class': 'alert-message' }, [
				_('还没有快照。点「创建快照」可以立刻保存当前配置与数据面。')
			]));
		}
		else {
			var rows = [];

			for (var i = 0; i < list.length; i++)
				rows.push(this.snapshotRow(list[i]));

			nodes.push(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, [ _('时间') ]),
					E('th', { 'class': 'th' }, [ _('原因') ]),
					E('th', { 'class': 'th' }, [ _('大小') ]),
					E('th', { 'class': 'th' }, [ _('操作') ])
				])
			].concat(rows)));
		}

		replaceChildren(this.snapshotNode, nodes);
	},

	refreshSnapshots: function() {
		var self = this;

		return safe(callSnapshots(), null).then(function(res) {
			self.snapshots = res;
			self.updateSnapshotView();

			if (!res)
				self.notify(_('无法获取快照列表：ubus 方法 snapshots 不可用'), 'danger');
		});
	},

	/* -------------------------------------------------------------- */
	/* 诊断                                                            */
	/* -------------------------------------------------------------- */

	updateDiagView: function() {
		var text = '';

		/* ubus 契约是 { text }，这里同时兼容直接返回字符串的实现 */
		if (typeof(this.diag) === 'string')
			text = this.diag;
		else if (this.diag && typeof(this.diag.text) === 'string')
			text = this.diag.text;
		else if (this.diag && this.diag.text != null)
			text = String(this.diag.text);

		if (this.diag && this.diag.generating === true)
			text = _('正在生成诊断报告，请稍候…');
		else if (!text && !this.diag)
			text = _('无法获取诊断信息：smartwand 可能未运行，或 ubus 方法 diag 不可用。');

		if (this.diagNode)
			this.diagNode.value = text;

		this.updateDiagStatus();
	},

	handleDiag: function(ev) {
		var self = this;

		if (this.diagBtn)
			this.diagBtn.disabled = true;

		/* 后台生成：触发一次，然后轮询直到 ready（不阻塞页面） */
		this.diagPolling = true;
		this.pollDiag();

		return Promise.resolve();
	},

	pollDiag: function() {
		var self = this;

		return safe(callDiag(), null).then(function(res) {
			if (res && res.ready === true) {
				self.diag = res;
				self.diagPolling = false;
				self.updateDiagView();

				if (self.diagBtn)
					self.diagBtn.disabled = false;

				self.notify(_('诊断信息已刷新'), 'info');
				return;
			}

			if (self.diagPolling) {
				self.diag = res;
				self.updateDiagView();

				window.setTimeout(function() {
					self.pollDiag();
				}, 1500);
			}
		}).catch(function(err) {
			self.diagPolling = false;

			if (self.diagBtn)
				self.diagBtn.disabled = false;

			self.notify(_('诊断失败：') + errText(err), 'danger');
		});
	},

	/* 复制到剪贴板：优先 Clipboard API，非安全上下文回退到选中 + execCommand */
	handleCopy: function(ev) {
		var self = this;
		var text = (this.diagNode && this.diagNode.value) ? this.diagNode.value : '';

		if (!text) {
			this.notify(_('没有可复制的诊断文本'), 'warning');
			return Promise.resolve();
		}

		function fallback() {
			try {
				self.diagNode.focus();
				self.diagNode.select();

				if (document.execCommand && document.execCommand('copy')) {
					self.notify(_('诊断文本已复制到剪贴板'), 'info');
					return;
				}
			}
			catch (e) { }

			self.notify(_('复制失败，请手动选中文本复制'), 'warning');
		}

		try {
			if (navigator.clipboard && typeof(navigator.clipboard.writeText) === 'function')
				return navigator.clipboard.writeText(text).then(function() {
					self.notify(_('诊断文本已复制到剪贴板'), 'info');
				}).catch(function() {
					fallback();
				});
		}
		catch (e) { }

		fallback();

		return Promise.resolve();
	},

	/* -------------------------------------------------------------- */
	/* 创建 / 回滚                                                     */
	/* -------------------------------------------------------------- */

	handleResetConfig: function(ev) {
		var self = this;

		if (ev != null)
			ev.preventDefault();

		return ui.showModal(_('确认恢复默认配置'), [
			E('p', {}, [
				_('这会清空当前的全部配置：线路、负载均衡、策略路由、域名分流、订阅出口、GEO 与代理共存设置，'
				  + '全部回到出厂默认值。')
			]),
			E('p', {}, [
				E('strong', {}, [ _('现有配置会先备份到 /etc/config/smartwan.bak.<时间戳>') ]),
				_('，恢复后如需找回可用 SSH 或文件管理拷回。')
			]),
			E('div', { 'class': 'right' }, [
				E('button', {
					'class': 'cbi-button',
					'click': ui.hideModal
				}, [ _('取消') ]),
				' ',
				E('button', {
					'class': 'cbi-button cbi-button-negative',
					'click': function() {
						ui.hideModal();

						return callResetConfig().then(function(res) {
							var out = res || {};

							if (out.ok === true) {
								self.notify(_('已恢复默认配置') + (out.backup
									? _('；原配置备份在 ') + out.backup : ''), 'info');

								window.setTimeout(function() { window.location.reload(); }, 1500);
							}
							else {
								var msg = (Array.isArray(out.errors) && out.errors.length)
									? out.errors.join('；') : _('未知原因');

								self.notify(_('恢复默认配置失败：') + msg, 'danger');
							}

							return out;
						}).catch(function(err) {
							self.notify(_('恢复默认配置失败：') + errText(err), 'danger');
						});
					}
				}, [ _('确认恢复') ])
			])
		]);
	},

	notify: function(msg, type) {
		ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
	},

	setBusy: function(btn, busy, text) {
		if (!btn)
			return;

		btn.disabled = !!busy;
		btn.textContent = text;
	},

	handleCreate: function(ev) {
		var self = this;
		var input = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('例如：调整分流规则前')
		});

		function doCreate() {
			var reason = String(input.value || '').replace(/^\s+|\s+$/g, '');

			ui.hideModal();
			self.setBusy(self.createBtn, true, _('正在创建…'));

			/* 没填原因就不传该参数，避免后端收到 null */
			var req = reason ? callSnapshot(reason) : callSnapshot();

			return Promise.resolve(req).then(function(res) {
				if (res && res.ok === false)
					self.notify(_('创建快照失败'), 'danger');
				else
					self.notify(_('已创建快照') + ((res && res.ts != null) ? '：' + fmtTime(res.ts) : ''), 'info');
			}).catch(function(err) {
				self.notify(_('创建快照失败：') + errText(err), 'danger');
			}).then(function() {
				self.setBusy(self.createBtn, false, _('创建快照'));
				return self.refreshSnapshots();
			});
		}

		ui.showModal(_('创建快照'), [
			E('p', {}, [ _('给这个快照写一个原因，便于以后回滚时辨认。留空则记为手动快照。') ]),
			E('div', { 'class': 'cbi-value' }, [
				E('div', { 'class': 'cbi-value-field' }, [ input ])
			]),
			E('div', { 'class': 'right' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button',
					'click': ui.hideModal
				}, [ _('取消') ]),
				' ',
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-positive',
					'click': doCreate
				}, [ _('创建') ])
			])
		]);
	},

	confirmRollback: function(item) {
		var self = this;

		if (!item || !item.ts) {
			this.notify(_('没有可用的快照'), 'warning');
			return Promise.resolve();
		}

		function doRollback() {
			var ts = item.ts;
			var num = Number(ts);

			ui.hideModal();
			self.setBusy(self.preRollbackBtn, true, _('正在回滚…'));

			// ubus 方法只接受字符串类型的时间戳；数值必须转成字符串，否则严格类型校验返回 code 2。
			return Promise.resolve(callRollback(String(ts))).then(function(res) {
				if (res && res.ok === false)
					self.notify(_('回滚失败'), 'danger');
				else
					self.notify(_('已回滚到快照') + ' ' + fmtTime(item.ts), 'info');
			}).catch(function(err) {
				self.notify(_('回滚失败：') + errText(err), 'danger');
			}).then(function() {
				self.setBusy(self.preRollbackBtn, false, _('回滚到上一个快照'));
				return Promise.all([ self.refreshSnapshots(), safe(callDiag(), null).then(function(res) {
					if (res)
						self.diag = res;
					self.updateDiagView();
				}) ]);
			});
		}

		ui.showModal(_('确认回滚'), [
			E('p', {}, [
				_('即将回滚到下面这个快照，回滚会覆盖当前的 uci 配置并重新下发数据面：')
			]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ _('时间') ]),
					E('td', { 'class': 'td' }, [ fmtTime(item.ts) ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td sw-label' }, [ _('原因') ]),
					E('td', { 'class': 'td' }, [ item.reason ])
				])
			]),
			E('div', { 'class': 'alert-message warning' }, [
				_('回滚期间网络短暂中断；尚未保存的页面修改会丢失。确认继续吗？')
			]),
			E('div', { 'class': 'right' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button',
					'click': ui.hideModal
				}, [ _('取消') ]),
				' ',
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-negative',
					'click': doRollback
				}, [ _('确认回滚') ])
			])
		]);
	},

	/* 第二个快照 = 上一个快照（列表已按时间倒序） */
	handleRollbackPrevious: function(ev) {
		var list = this.snapshotList();

		if (list.length < 2) {
			this.notify(_('快照不足两个，无法回滚到上一个快照'), 'warning');
			return Promise.resolve();
		}

		return this.confirmRollback(list[1]);
	}
});
