(function () {
	'use strict';

	if (typeof window.wpfhShAdmin === 'undefined') {
		return;
	}

	var cfg = window.wpfhShAdmin;
	var i18n = cfg.i18n || {};

	function setStatus(el, text, cls) {
		if (!el) {
			return;
		}
		el.textContent = text;
		el.classList.remove('is-success', 'is-error');
		if (cls) {
			el.classList.add(cls);
		}
	}

	// Inspect live HTTP security headers (Pro).
	var inspectBtn = document.getElementById('wpfh-sh-inspect-headers-btn');
	var headersStatus = document.getElementById('wpfh-sh-headers-status');
	var headersOutput = document.getElementById('wpfh-sh-headers-output');

	if (inspectBtn) {
		inspectBtn.addEventListener('click', function () {
			inspectBtn.disabled = true;
			setStatus(headersStatus, i18n.checking || 'Inspecting live headers...', '');
			if (headersOutput) {
				headersOutput.hidden = true;
				headersOutput.textContent = '';
			}

			var fd = new FormData();
			fd.append('action', 'wpfh_sh_inspect_headers');
			fd.append('nonce', cfg.nonce || '');

			fetch(cfg.ajaxUrl, {
				method: 'POST',
				credentials: 'same-origin',
				body: fd
			})
				.then(function (res) {
					return res.json();
				})
				.then(function (payload) {
					if (!payload || !payload.success || !payload.data) {
						var msg = (payload && payload.data && payload.data.message) ? payload.data.message : (i18n.checkFailed || 'Could not inspect headers.');
						setStatus(headersStatus, msg, 'is-error');
						return;
					}

					var lines = ['HTTP Status: ' + payload.data.status_code];
					var hdrs = payload.data.headers || {};
					Object.keys(hdrs).forEach(function (k) {
						lines.push(k + ': ' + hdrs[k]);
					});

					setStatus(headersStatus, 'HTTP ' + payload.data.status_code, 'is-success');
					if (headersOutput) {
						headersOutput.textContent = lines.join('\n');
						headersOutput.hidden = false;
					}
				})
				.catch(function () {
					setStatus(headersStatus, i18n.checkFailed || 'Could not inspect headers.', 'is-error');
				})
				.finally(function () {
					inspectBtn.disabled = false;
				});
		});
	}

	// Restore default bad-bot scanner list (Pro).
	var restoreBtn = document.getElementById('wpfh-sh-restore-bots-btn');
	var botsTextarea = document.getElementById('wpfh-sh-bad-bots');
	var botsStatus = document.getElementById('wpfh-sh-bots-status');

	if (restoreBtn && botsTextarea) {
		restoreBtn.addEventListener('click', function () {
			botsTextarea.value = cfg.defaultBots || '';
			setStatus(botsStatus, i18n.botsRestored || 'Default scanner signatures restored.', 'is-success');
		});
	}

	// Local User-Agent matcher tester (Pro).
	var uaInput = document.getElementById('wpfh-sh-ua-test-input');
	var uaBtn = document.getElementById('wpfh-sh-ua-test-btn');
	var uaResult = document.getElementById('wpfh-sh-ua-test-result');

	if (uaBtn && uaInput && botsTextarea) {
		uaBtn.addEventListener('click', function () {
			var sample = (uaInput.value || '').trim();
			if (!sample) {
				setStatus(uaResult, i18n.uaEmpty || 'Enter a User-Agent string to test.', 'is-error');
				return;
			}

			var sampleLower = sample.toLowerCase();
			var patterns = (botsTextarea.value || '').split(/\r?\n/);
			var matched = '';

			for (var i = 0; i < patterns.length; i++) {
				var p = patterns[i].trim();
				if (p && sampleLower.indexOf(p.toLowerCase()) !== -1) {
					matched = p;
					break;
				}
			}

			if (matched) {
				setStatus(uaResult, (i18n.uaBlocked || 'BLOCKED — Matches rule:') + ' ' + matched, 'is-error');
			} else {
				setStatus(uaResult, i18n.uaAllowed || 'ALLOWED — Does not match any active bad-bot signature.', 'is-success');
			}
		});
	}
})();
