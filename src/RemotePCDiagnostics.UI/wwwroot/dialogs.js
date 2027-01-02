// Shared modal behavior, including dialogs added by a remote Blazor render.
(() => {
    const selector = '[role="dialog"][aria-modal="true"]';
    const focusable = 'button, a[href], input, select, textarea, [tabindex]';
    let stack = [];
    const inertBefore = new Map();
    const visible = el => !el.disabled && el.tabIndex >= 0 && !el.closest('[inert]') && el.getClientRects().length > 0;
    const top = () => stack.at(-1)?.dialog;
    const focusFirst = dialog => (Array.from(dialog.querySelectorAll(focusable)).find(visible) || dialog).focus({ preventScroll: true });

    function refresh() {
        const dialogs = Array.from(document.querySelectorAll(selector));
        const removed = stack.filter(item => !dialogs.includes(item.dialog));
        stack = stack.filter(item => dialogs.includes(item.dialog));
        for (const dialog of dialogs) {
            if (!stack.some(item => item.dialog === dialog)) {
                stack.push({ dialog, opener: document.activeElement });
            }
        }
        // Confirmations sit above drawers even when their markup precedes the drawer.
        const zOf = el => parseInt(getComputedStyle(el).zIndex, 10) || 0;
        stack.sort((a, b) => zOf(a.dialog) - zOf(b.dialog));
        const current = top();
        const desired = new Set();
        if (current) {
            for (let branch = current; branch.parentElement; branch = branch.parentElement) {
                for (const sibling of branch.parentElement.children) {
                    if (sibling !== branch && !sibling.matches('script, style, .drawer-backdrop, .svc-modal-backdrop')) desired.add(sibling);
                }
                if (branch.parentElement === document.body) break;
            }
        }
        for (const [el, original] of inertBefore) {
            if (!desired.has(el)) { el.inert = original; inertBefore.delete(el); }
        }
        for (const el of desired) {
            if (!inertBefore.has(el)) inertBefore.set(el, el.inert);
            el.inert = true;
        }
        // Restore the most recently closed opener, or the outer opener if several dialogs closed together.
        const opener = removed[0]?.opener;
        if (opener?.isConnected && !opener.closest('[inert]') && (!current || current.contains(opener))) opener.focus({ preventScroll: true });
        if (current && !current.contains(document.activeElement)) focusFirst(current);
    }
    document.addEventListener('keydown', event => {
        if (event.key === ' ' && event.target instanceof Element && event.target.matches('[role="button"]:not(button):not(input):not(textarea):not(select)')) {
            event.preventDefault();
        }
        const dialog = top();
        if (!dialog || event.key !== 'Tab') return;
        const controls = Array.from(dialog.querySelectorAll(focusable)).filter(visible);
        const first = controls[0] || dialog, last = controls.at(-1) || dialog;
        if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
            event.preventDefault(); last.focus();
        } else if (!event.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) {
            event.preventDefault(); first.focus();
        }
    }, true);
    document.addEventListener('focusin', event => {
        const dialog = top();
        if (dialog && !dialog.contains(event.target)) focusFirst(dialog);
    });

    function markDesktopHost() {
        if ((window.chrome && window.chrome.webview) || (window.RemoteBlazor && window.RemoteBlazor.isOwner)) {
            document.documentElement.classList.add('rpd-desktop-host');
        }
    }

    function updateDocumentTitle() {
        const shell = document.querySelector('.app[data-rpcd-machine]');
        const machine = (shell?.dataset.rpcdMachine || document.querySelector('.topbar .pc')?.textContent || '').trim();
        if (machine && document.title !== machine) {
            document.title = machine;
        }
    }

    function hasRemoteUiConnected() {
        try {
            const state = window.RemoteControl && typeof window.RemoteControl.getState === 'function'
                ? window.RemoteControl.getState()
                : null;
            if (!state || !Array.isArray(state.participants)) return false;
            const hasOwner = state.participants.some(p => p.owner);
            return state.participants.some(p => hasOwner ? !p.owner : p.id !== state.myClientId);
        } catch (e) {
            return false;
        }
    }

    let ringTimer = null;
    let ringCtx = null;

    function playRingBurst() {
        try {
            const Ctx = window.AudioContext || window.webkitAudioContext;
            if (!Ctx) return;
            if (!ringCtx) ringCtx = new Ctx();
            if (ringCtx.state === 'suspended') ringCtx.resume().catch(() => { });
            const now = ringCtx.currentTime;
            const gain = ringCtx.createGain();
            gain.gain.setValueAtTime(0.0001, now);
            gain.gain.exponentialRampToValueAtTime(0.08, now + 0.03);
            gain.gain.setValueAtTime(0.08, now + 0.72);
            gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.8);
            gain.connect(ringCtx.destination);
            for (const freq of [440, 480]) {
                const osc = ringCtx.createOscillator();
                osc.type = 'sine';
                osc.frequency.setValueAtTime(freq, now);
                osc.connect(gain);
                osc.start(now);
                osc.stop(now + 0.82);
            }
        } catch (e) { }
    }

    function startIncomingRing() {
        if (ringTimer !== null) return;
        playRingBurst();
        ringTimer = setInterval(playRingBurst, 3000);
    }

    function stopIncomingRing() {
        if (ringTimer !== null) {
            clearInterval(ringTimer);
            ringTimer = null;
        }
    }

    window.addEventListener('pagehide', stopIncomingRing);

    function updateVoiceStatus() {
        const remoteConnected = hasRemoteUiConnected();
        let incomingRing = false;
        for (const el of document.querySelectorAll('.rbwv-voice-status')) {
            const stateAttr = (el.getAttribute('data-voice-state') || '').toLowerCase();
            const text = (el.textContent || '').trim();
            const isIdle = stateAttr === 'idle' || text === 'Waiting for a voice call';
            const isIncoming = stateAttr === 'incoming' || text === 'The remote user is requesting a voice call.';
            const isCalling = stateAttr === 'calling' || text === 'Waiting for the person at the PC…';
            const isRinging = isIncoming || isCalling;
            const isConnecting = stateAttr === 'connecting' || text === 'Connecting voice…' || text === 'Opening microphone…' || text === 'Connecting voice controls…';
            const isActive = stateAttr === 'active' || text === 'Voice connected';
            if (isIncoming) incomingRing = true;
            el.classList.toggle('rbwv-voice-idle', isIdle);
            el.classList.toggle('rbwv-voice-ringing', isRinging);
            el.classList.toggle('rbwv-voice-connecting', isConnecting);
            el.classList.toggle('rbwv-voice-active', isActive);
            const tip = isIdle
                ? 'Voice ready · Waiting for incoming call'
                : text;
            if (tip) {
                el.setAttribute('title', tip);
                el.setAttribute('aria-label', tip);
            } else {
                el.removeAttribute('title');
                el.removeAttribute('aria-label');
            }
            // On an incoming call, the Accept button already shows the ringing phone icon and the PC rings audibly.
            el.style.display = (remoteConnected && !isIncoming) ? '' : 'none';
        }
        if (incomingRing) startIncomingRing();
        else stopIncomingRing();
        for (const el of document.querySelectorAll('.rbwv-voice-act')) {
            const text = (el.textContent || '').trim();
            const isAccept = text === 'Accept';
            el.classList.toggle('rbwv-voice-accept', isAccept);
            el.classList.toggle('rbwv-voice-call', !isAccept);
            const tip = isAccept ? 'Accept voice call' : 'Start voice call';
            el.setAttribute('title', tip);
            el.setAttribute('aria-label', tip);
        }
        for (const el of document.querySelectorAll('.rbwv-voice-mute')) {
            const text = (el.textContent || '').trim();
            const isMuted = text === 'Unmute';
            el.classList.toggle('rbwv-voice-muted', isMuted);
            const tip = isMuted ? 'Unmute microphone' : 'Mute microphone';
            el.setAttribute('title', tip);
            el.setAttribute('aria-label', tip);
        }
        for (const el of document.querySelectorAll('.rbwv-voice-end')) {
            const text = (el.textContent || '').trim();
            const tip = text === 'Decline' ? 'Decline voice call' : 'Hang up';
            el.setAttribute('title', tip);
            el.setAttribute('aria-label', tip);
        }
    }

    function remotePersonName() {
        const host = document.getElementById('rbwv-session-controls');
        const name = host && host.getAttribute('data-remote-name');
        return name ? name.trim() : '';
    }

    function updateControlStatus() {
        const statuses = document.querySelectorAll('.rbwv-control-status');
        const shell = document.querySelector('.app[data-rpcd-version]');

        let inControl = null;
        let connection = navigator.onLine ? 'unknown' : 'offline';
        if (window.RemoteControl && typeof window.RemoteControl.getState === 'function') {
            const state = window.RemoteControl.getState();
            if (state) {
                if (navigator.onLine && ['connected', 'connecting', 'reconnecting', 'disconnected'].includes(state.connectionState)) {
                    connection = state.connectionState;
                }
                // RemoteBlazorWebView builds before connectionState still show this notice once the page's stream to the
                // session has closed. The page then keeps its last copy, so the control it had is no longer true.
                if (connection === 'unknown' && !state.restarting && document.getElementById('rbwv-connection-lost')) {
                    connection = 'disconnected';
                }
                if (state.restarting) {
                    if (shell) {
                        shell.dataset.rpcdConnection = connection;
                        shell.dataset.rpcdControl = 'restarting';
                    }
                    for (const el of statuses) {
                        el.dataset.rpcdConnection = connection;
                        el.dataset.rpcdControl = 'restarting';
                        if (el.textContent !== 'Restarting…') {
                            el.textContent = 'Restarting…';
                            el.classList.remove('rbwv-in-control', 'rbwv-remote-control');
                        }
                        const bar = el.closest('.rbwv-control-bar');
                        if (bar) syncControlToggle(bar, !isRemoteDisplay(), null, true);
                    }
                    return;
                }
                if (connection === 'connected' || connection === 'unknown') {
                    inControl = state.iHaveControl;
                }
            }
        }

        const control = inControl === true ? 'in-control' : inControl === false ? 'view-only' : 'unknown';
        if (shell) {
            shell.dataset.rpcdConnection = connection;
            shell.dataset.rpcdControl = control;
        }

        for (const el of statuses) {
            el.dataset.rpcdConnection = connection;
            let isLocal = inControl;
            if (isLocal === null) {
                const current = (el.textContent || '').trim();
                if (current.includes('You have control') || current === 'In control' || current.includes('🟢')) {
                    isLocal = true;
                } else if (current.includes('has control') || current === 'Remote control' || current.includes('in control') || current.includes('🔴')) {
                    isLocal = false;
                }
            }

            el.dataset.rpcdControl = control;
            if (isLocal === true) {
                if (el.textContent !== '🟢 In control') {
                    el.textContent = '🟢 In control';
                    el.classList.add('rbwv-in-control');
                    el.classList.remove('rbwv-remote-control');
                    el.title = 'You have control';
                }
            } else if (isLocal === false) {
                const who = remotePersonName();
                const pillText = who ? `🔴 ${who} in control` : '🔴 Remote control';
                const pillTitle = who ? `${who} has control` : 'Remote technician has control';
                if (el.textContent !== pillText) {
                    el.textContent = pillText;
                    el.classList.add('rbwv-remote-control');
                    el.classList.remove('rbwv-in-control');
                    el.title = pillTitle;
                }
            }
            const bar = el.closest('.rbwv-control-bar');
            if (bar) {
                syncControlToggle(bar, !isRemoteDisplay(), isLocal, false);
            }
        }
    }

    function ensureSegmentedSlider(container) {
        if (!container) return;
        let thumb = container.querySelector(':scope > .rpd-seg-thumb');
        if (!thumb) {
            if (container.classList.contains('theme-switch')) return;
            thumb = document.createElement('span');
            thumb.className = 'rpd-seg-thumb';
            thumb.setAttribute('aria-hidden', 'true');
            container.prepend(thumb);
        }
        if (!container.classList.contains('has-thumb')) {
            container.classList.add('has-thumb');
        }

        if (!container.dataset.rpdSwipeBound) {
            container.dataset.rpdSwipeBound = '1';
            let pointerId = null;
            let startX = 0;
            let thumbStartLeft = 0;
            let dragging = false;

            // Watch only button state attributes inside this segmented control so Blazor class="on" updates
            // (clicks, keyboard, initial preference load, remote updates) immediately slide the thumb without
            // re-enabling a document-wide attribute observer.
            new MutationObserver(mutations => {
                if (mutations.some(m => m.target && m.target.tagName === 'BUTTON')) {
                    positionSegmentedThumb(container);
                }
            }).observe(container, { subtree: true, attributes: true, attributeFilter: ['class', 'aria-checked', 'aria-pressed'] });

            if (typeof ResizeObserver !== 'undefined') {
                new ResizeObserver(() => positionSegmentedThumb(container)).observe(container);
            }

            const buttons = () => Array.from(container.querySelectorAll(':scope > button'));
            const bounds = () => {
                const btns = buttons();
                if (!btns.length) return { min: 2, max: 2 };
                const first = btns[0];
                const last = btns[btns.length - 1];
                return { min: first.offsetLeft, max: last.offsetLeft + last.offsetWidth };
            };

            container.addEventListener('pointerdown', e => {
                if (e.button !== 0 && e.pointerType === 'mouse') return;
                const active = container.querySelector(':scope > button.on');
                if (!active) return;
                pointerId = e.pointerId;
                startX = e.clientX;
                thumbStartLeft = active.offsetLeft;
                dragging = false;
            });

            container.addEventListener('pointermove', e => {
                if (pointerId !== e.pointerId) return;
                const dx = e.clientX - startX;
                if (!dragging && Math.abs(dx) < 5) return;
                if (!dragging) {
                    dragging = true;
                    container.classList.add('is-dragging');
                    try { container.setPointerCapture(pointerId); } catch (_) { }
                }
                const t = container.querySelector(':scope > .rpd-seg-thumb');
                if (!t) return;
                const b = bounds();
                const w = t.offsetWidth || 48;
                const x = Math.max(b.min, Math.min(b.max - w, thumbStartLeft + dx));
                t.style.transform = `translateX(${x}px)`;
                e.preventDefault();
            });

            const finishDrag = e => {
                if (pointerId !== e.pointerId) return;
                const wasDragging = dragging;
                pointerId = null;
                dragging = false;
                container.classList.remove('is-dragging');
                if (!wasDragging) return;
                const t = container.querySelector(':scope > .rpd-seg-thumb');
                const center = t ? (new DOMMatrixReadOnly(getComputedStyle(t).transform).m41 + t.offsetWidth / 2) : 0;
                const enabled = buttons().filter(btn => !btn.disabled);
                let best = null;
                let bestDist = Infinity;
                for (const btn of enabled) {
                    const btnCenter = btn.offsetLeft + btn.offsetWidth / 2;
                    const dist = Math.abs(btnCenter - center);
                    if (dist < bestDist) {
                        bestDist = dist;
                        best = btn;
                    }
                }
                if (best && !best.classList.contains('on')) {
                    best.click();
                }
                positionSegmentedThumb(container);
                // Swallow the trailing click synthesized after a drag
                const suppress = ev => { ev.stopPropagation(); ev.preventDefault(); };
                container.addEventListener('click', suppress, { capture: true, once: true });
                setTimeout(() => container.removeEventListener('click', suppress, { capture: true }), 0);
            };

            container.addEventListener('pointerup', finishDrag);
            container.addEventListener('pointercancel', finishDrag);
        }

        positionSegmentedThumb(container);
    }

    function positionSegmentedThumb(container) {
        if (!container || container.classList.contains('is-dragging')) return;
        const thumb = container.querySelector(':scope > .rpd-seg-thumb');
        const active = container.querySelector(':scope > button.on');
        if (!thumb || !active || active.offsetWidth === 0) return;
        thumb.style.width = `${active.offsetWidth}px`;
        thumb.style.transform = `translateX(${active.offsetLeft}px)`;
    }

    function syncSegmentedControls() {
        for (const sw of document.querySelectorAll('.theme-switch, .rpd-control-toggle')) {
            ensureSegmentedSlider(sw);
        }
    }

    // The control bar's texts in the app's language (MainLayout writes them on the bar's host element).
    function readControlL10n() {
        const hostEl = document.getElementById('rbwv-session-controls');
        const raw = hostEl && hostEl.getAttribute('data-l10n');
        if (!raw) return {};
        try { return JSON.parse(raw) || {}; } catch { return {}; }
    }

    // Keep "Restart app" explicit so it is never mistaken for a PC reboot; "Confirm" / "Cancel" on confirm step.
    function relabelRestart(bar) {
        const label = (sel, text, title) => {
            const el = bar.querySelector(sel);
            if (!el) return;
            if (el.textContent !== text) el.textContent = text;
            if (title && el.title !== title) el.title = title;
        };
        const l10n = readControlL10n();
        label(':scope > .rbwv-control-restart', l10n.restartApp || 'Restart app',
            l10n.restartAppTitle || 'Restart the Remote PC Diagnostics app (does not reboot the PC)');
        label(':scope > .rbwv-control-confirm', l10n.confirm || 'Confirm');
        label(':scope > .rbwv-control-cancel', l10n.cancel || 'Cancel');
    }

    // Restart comes first, then the control toggle (Technician or PC | You), then the voice call parts.
    function placeToggle(bar, toggle) {
        const restartParts = bar.querySelectorAll(':scope > .rbwv-control-restart, :scope > .rbwv-control-confirm, :scope > .rbwv-control-cancel');
        const after = restartParts.length ? restartParts[restartParts.length - 1] : null;
        if (after) {
            if (after.nextElementSibling !== toggle) after.after(toggle);
        } else if (bar.firstElementChild !== toggle) {
            bar.prepend(toggle);
        }
    }

    function syncControlToggle(bar, isOwner, iHaveControl, restarting) {
        if (!bar) return;
        relabelRestart(bar);
        let toggle = bar.querySelector(':scope > .rpd-control-toggle');
        if (restarting || iHaveControl === null) {
            bar.classList.remove('rpd-has-toggle');
            if (toggle) toggle.hidden = true;
            return;
        }

        const giveBtn = bar.querySelector('.rbwv-control-give');
        const takeBtn = bar.querySelector('.rbwv-control-take');
        const localHasControl = iHaveControl === true;

        if (!toggle) {
            toggle = document.createElement('div');
            toggle.className = 'rpd-control-toggle';
            toggle.setAttribute('role', 'radiogroup');
            toggle.setAttribute('aria-label', 'Control ownership');
            toggle.dataset.testid = 'control-toggle';

            const makeBtn = (side, label) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'rpd-seg-btn';
                btn.setAttribute('role', 'radio');
                btn.dataset.side = side;
                btn.dataset.testid = `control-${side}`;
                const dot = document.createElement('span');
                dot.className = 'rpd-seg-dot';
                dot.setAttribute('aria-hidden', 'true');
                const txt = document.createElement('span');
                txt.textContent = label;
                btn.append(dot, txt);
                btn.addEventListener('click', () => {
                    if (btn.disabled || btn.classList.contains('on')) return;
                    const g = bar.querySelector('.rbwv-control-give');
                    const t = bar.querySelector('.rbwv-control-take');
                    if (side === 'remote') {
                        if (g) g.click();
                    } else if (side === 'local') {
                        if (t) t.click();
                    }
                });
                return btn;
            };

            toggle.append(makeBtn('remote', 'Remote'), makeBtn('local', 'Local'));
        }
        placeToggle(bar, toggle);

        // The sides are this page's: "You" is whoever looks at it, the other side is the technician (on the PC's window) or the
        // PC (on the technician's page). Plain Remote | Local read backwards on the technician's page.
        const l10n = readControlL10n();
        const fmt = (tpl, arg) => (tpl || '').replace('{0}', arg);
        const setLabel = (side, text) => {
            const span = toggle.querySelector(`[data-side="${side}"] > span:last-child`);
            if (span && span.textContent !== text) span.textContent = text;
        };
        const who = remotePersonName();
        setLabel('remote', (localHasControl && giveBtn) ? (l10n.giveControl || 'Give control') : (isOwner ? (who || l10n.technician || 'Technician') : (l10n.pc || 'PC')));
        setLabel('local', (!localHasControl && takeBtn) ? (l10n.takeControl || 'Take control') : (l10n.you || 'You'));

        toggle.hidden = false;
        bar.classList.add('rpd-has-toggle');
        toggle.classList.toggle('is-you', localHasControl);
        toggle.classList.toggle('is-other', !localHasControl);

        const remoteBtn = toggle.querySelector('[data-side="remote"]');
        const localBtn = toggle.querySelector('[data-side="local"]');
        if (remoteBtn && localBtn) {
            remoteBtn.classList.toggle('on', !localHasControl);
            remoteBtn.setAttribute('aria-checked', !localHasControl ? 'true' : 'false');
            localBtn.classList.toggle('on', localHasControl);
            localBtn.setAttribute('aria-checked', localHasControl ? 'true' : 'false');

            if (localHasControl) {
                localBtn.disabled = false;
                remoteBtn.disabled = !giveBtn;
                localBtn.title = l10n.youHaveControl || 'You have control';
                remoteBtn.title = giveBtn
                    ? (isOwner
                        ? (who ? fmt(l10n.giveToPerson || 'Give control to {0}', who) : (l10n.giveToTechnician || 'Give control to remote technician'))
                        : (l10n.giveBackToHost || 'Give control back to host'))
                    : (l10n.noOtherUser || 'No other user connected');
            } else {
                remoteBtn.disabled = false;
                localBtn.disabled = !takeBtn;
                remoteBtn.title = isOwner
                    ? (who ? fmt(l10n.personHasControl || '{0} has control', who) : (l10n.technicianHasControl || 'Remote technician has control'))
                    : (l10n.hostHasControl || 'Host has control');
                localBtn.title = takeBtn ? (l10n.takeControl || 'Take control') : (l10n.waitingForHost || 'Waiting for host to give control');
            }
        }

        ensureSegmentedSlider(toggle);
    }

    function isRemoteDisplay() {
        if (window.RemoteBlazor && typeof window.RemoteBlazor.isOwner === 'boolean') {
            return !window.RemoteBlazor.isOwner;
        }
        if (window.RemoteControl && typeof window.RemoteControl.getState === 'function') {
            const s = window.RemoteControl.getState();
            if (s && typeof s.isOwner === 'boolean') return !s.isOwner;
        }
        if (!document.documentElement.classList.contains('rpd-desktop-host') && !(window.chrome && window.chrome.webview)) {
            return true;
        }
        return false;
    }

    // Saves a file the app built in the browser that shows the app (a remote technician's). Where the browser has a Save As picker
    // (Chrome, Edge) the person picks the folder and name; cancelling saves nothing. Where it doesn't (Firefox, Safari), or the picker
    // is refused (no click left to answer it after the round trip, or a cross-origin frame), it downloads instead.
    async function saveAsFile(filename, content, mimeType) {
        const type = mimeType || 'text/html;charset=utf-8';
        const name = filename || 'qa-certificate.html';
        if (typeof window.showSaveFilePicker === 'function') {
            try {
                const dot = name.lastIndexOf('.');
                const ext = dot > 0 ? name.slice(dot) : '.html';
                const handle = await window.showSaveFilePicker({
                    suggestedName: name,
                    types: [{ description: ext.slice(1).toUpperCase(), accept: { [type.split(';')[0]]: [ext] } }],
                });
                const writable = await handle.createWritable();
                await writable.write(new Blob([content], { type: type }));
                await writable.close();
                return true;
            } catch (e) {
                if (e && e.name === 'AbortError') return false;
                console.warn('saveAsFile picker unavailable, downloading instead:', e);
            }
        }
        return download(name, content, type);
    }

    function download(filename, content, type) {
        try {
            const blob = new Blob([content], { type: type });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => {
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
            }, 1000);
            return true;
        } catch (e) {
            console.error('saveAsFile failed:', e);
            return false;
        }
    }

    window.saveAsFile = saveAsFile;

    // Opens an HTML page the app built (the client report) in a new tab of whichever browser shows the app: the remote technician's for a
    // remote session. The blob holds only that markup; nothing is fetched or run.
    function openHtml(content) {
        try {
            const url = URL.createObjectURL(new Blob([content], { type: 'text/html;charset=utf-8' }));
            const a = document.createElement('a');
            a.href = url;
            a.target = '_blank';
            a.rel = 'noopener';
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 60000);
            return true;
        } catch (e) {
            console.error('openHtml failed:', e);
            return false;
        }
    }

    function getControlInfo() {
        const isRemote = isRemoteDisplay();
        let hasRemoteSession = false;
        let technicianHasControl = false;
        let localHasControl = true;

        if (window.RemoteControl && typeof window.RemoteControl.getState === 'function') {
            const state = window.RemoteControl.getState();
            if (state && Array.isArray(state.participants) && state.participants.length > 0) {
                hasRemoteSession = state.participants.some(p => !p.owner);
                const primary = state.participants.find(p => p.primary);
                if (primary) {
                    technicianHasControl = !primary.owner;
                    localHasControl = primary.owner;
                }
            } else if (state && typeof state.iHaveControl === 'boolean') {
                if (state.isOwner) {
                    localHasControl = state.iHaveControl;
                    technicianHasControl = !state.iHaveControl;
                } else {
                    technicianHasControl = state.iHaveControl;
                    localHasControl = !state.iHaveControl;
                }
            }
        }

        if (!hasRemoteSession && document.querySelector('.rbwv-control-status')) {
            hasRemoteSession = true;
        }

        return {
            isRemoteDisplay: isRemote,
            hasRemoteSession: hasRemoteSession,
            technicianHasControl: technicianHasControl,
            localHasControl: localHasControl
        };
    }

    function releaseControlToLocal() {
        if (window.RemoteControl && typeof window.RemoteControl.getState === 'function') {
            const state = window.RemoteControl.getState();
            if (state && Array.isArray(state.participants)) {
                const owner = state.participants.find(p => p.owner);
                if (owner && typeof window.RemoteControl.requestPrimary === 'function') {
                    window.RemoteControl.requestPrimary(owner.id);
                    return true;
                }
            }
        }
        const giveBtn = document.querySelector('.rbwv-control-give');
        if (giveBtn) {
            giveBtn.click();
            return true;
        }
        return false;
    }

    // A technician in control pressed Start on a hands-on test: control moves to the window at the PC for the test. Runs in
    // every page (the app's JS calls reach them all); only the page in control asks the relay, and the relay only lets the
    // controller pass control. Returns the technician's connection id (the controller's), so control can go back to them.
    function handControlToLocal() {
        const state = window.RemoteControl && typeof window.RemoteControl.getState === 'function' ? window.RemoteControl.getState() : null;
        if (!state || !Array.isArray(state.participants)) return null;
        const controller = state.participants.find(p => p.primary);
        const owner = state.participants.find(p => p.owner);
        if (!controller || controller.owner || !owner) return null;
        if (state.myClientId === controller.id && typeof window.RemoteControl.requestPrimary === 'function') {
            window.RemoteControl.requestPrimary(owner.id);
        }
        return controller.id;
    }

    // Control stays at the PC until the test ends (giveControlTo) or the technician takes it back from the session bar (the relay
    // lets the remote user who handed control over reclaim it). No idle timer: the person at the PC may step away mid-test (Bud, Dec 18).
    // The test is over: the window at the PC (in control now) gives control back to the technician. If their page joined
    // again since, it goes to the remote user who is there now.
    function giveControlTo(clientId) {
        const state = window.RemoteControl && typeof window.RemoteControl.getState === 'function' ? window.RemoteControl.getState() : null;
        if (!state || !state.iHaveControl || !Array.isArray(state.participants)) return false;
        const target = state.participants.find(p => p.id === clientId) || state.participants.find(p => !p.owner);
        if (!target || target.id === state.myClientId || typeof window.RemoteControl.requestPrimary !== 'function') return false;
        window.RemoteControl.requestPrimary(target.id);
        return true;
    }

    const controlSubscribers = new Map();
    function subscriberKey(dotNetRef) {
        return dotNetRef && typeof dotNetRef === 'object' && dotNetRef._id !== undefined ? dotNetRef._id : dotNetRef;
    }
    function notifyControlSubscribers() {
        if (controlSubscribers.size === 0) return;
        const info = getControlInfo();
        for (const [key, sub] of Array.from(controlSubscribers.entries())) {
            try {
                const p = sub.invokeMethodAsync('OnControlStateChanged', info);
                if (p && typeof p.catch === 'function') {
                    p.catch(() => controlSubscribers.delete(key));
                }
            } catch (e) {
                controlSubscribers.delete(key);
            }
        }
    }

    function resolveShopApiTarget(path) {
        const host = (window.location && window.location.hostname || '').toLowerCase();
        if (host.endsWith('.remotepcdiagnostics.com')) {
            return { url: 'https://remotepcdiagnostics.com' + path, credentials: 'include' };
        }
        if (host === 'peakswc.com' || (host.endsWith('.peakswc.com') && host !== 'mcp.peakswc.com')) {
            return { url: 'https://mcp.peakswc.com' + path, credentials: 'include' };
        }
        return { url: path, credentials: 'same-origin' };
    }

    async function publishReport(payloadJson) {
        try {
            const target = resolveShopApiTarget('/api/shop/reports');
            const res = await fetch(target.url, {
                method: 'POST',
                credentials: target.credentials,
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'RemotePCDiagnostics'
                },
                body: payloadJson
            });
            const text = await res.text();
            let data = null;
            try { data = JSON.parse(text); } catch { }
            return {
                ok: res.ok,
                status: res.status,
                id: data?.id || null,
                url: data?.url || null,
                shortHash: data?.shortHash || null,
                error: data?.error || (res.ok ? null : `HTTP ${res.status}`)
            };
        } catch (e) {
            return {
                ok: false,
                status: 0,
                id: null,
                url: null,
                shortHash: null,
                error: String(e?.message || e || 'Network error')
            };
        }
    }

    async function publishQaCertificate(snapshotJson) {
        try {
            const target = resolveShopApiTarget('/api/shop/qa-certificates');
            const res = await fetch(target.url, {
                method: 'POST',
                credentials: target.credentials,
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'RemotePCDiagnostics'
                },
                body: snapshotJson
            });
            const text = await res.text();
            let data = null;
            try { data = JSON.parse(text); } catch { }
            return {
                ok: res.ok,
                status: res.status,
                id: data?.id || null,
                url: data?.url || null,
                shortHash: data?.shortHash || null,
                error: data?.error || (res.ok ? null : `HTTP ${res.status}`)
            };
        } catch (e) {
            return {
                ok: false,
                status: 0,
                id: null,
                url: null,
                shortHash: null,
                error: String(e?.message || e || 'Network error')
            };
        }
    }

    async function uploadBenchmark(payloadJson) {
        try {
            const target = resolveShopApiTarget('/api/shop/benchmarks');
            const res = await fetch(target.url, {
                method: 'POST',
                credentials: target.credentials,
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'RemotePCDiagnostics'
                },
                body: payloadJson
            });
            const text = await res.text();
            let data = null;
            try { data = JSON.parse(text); } catch { }
            return {
                ok: res.ok,
                status: res.status,
                machineId: data?.machineId || null,
                compareUrl: data?.compareUrl || null,
                computers: typeof data?.computers === 'number' ? data.computers : 0,
                error: data?.error || (res.ok ? null : `HTTP ${res.status}`)
            };
        } catch (e) {
            return {
                ok: false,
                status: 0,
                machineId: null,
                compareUrl: null,
                computers: 0,
                error: String(e?.message || e || 'Network error')
            };
        }
    }

    window.rpdDom = {
        enterFullscreen: () => {
            try {
                if (document.documentElement.requestFullscreen && !document.fullscreenElement) {
                    Promise.resolve(document.documentElement.requestFullscreen()).catch(() => { });
                }
            } catch (_) { }
        },
        exitFullscreen: () => {
            try {
                if (document.exitFullscreen && document.fullscreenElement) {
                    Promise.resolve(document.exitFullscreen()).catch(() => { });
                }
            } catch (_) { }
        },
        measureRect: (selector) => {
            try {
                const el = document.querySelector(selector);
                if (el) {
                    const r = el.getBoundingClientRect();
                    if (r.width > 0 && r.height > 0) return [r.left, r.top, r.width, r.height];
                }
            } catch (_) { }
            return [0, 0, window.innerWidth, window.innerHeight];
        }
    };

    window.rpdSession = {
        isRemoteDisplay,
        saveAsFile,
        openHtml,
        publishReport,
        publishQaCertificate,
        uploadBenchmark,
        getControlInfo,
        releaseControlToLocal,
        handControlToLocal,
        giveControlTo,
        subscribeControl: (dotNetRef) => {
            if (!dotNetRef) return;
            const key = subscriberKey(dotNetRef);
            controlSubscribers.set(key, dotNetRef);
            try {
                const p = dotNetRef.invokeMethodAsync('OnControlStateChanged', getControlInfo());
                if (p && typeof p.catch === 'function') {
                    p.catch(() => controlSubscribers.delete(key));
                }
            } catch (e) {
                controlSubscribers.delete(key);
            }
        },
        unsubscribeControl: (dotNetRef) => {
            if (!dotNetRef) return;
            controlSubscribers.delete(subscriberKey(dotNetRef));
        }
    };

    let voiceHooked = false;
    function hookVoice() {
        if (voiceHooked) return;
        if (window.RemoteVoice && typeof window.RemoteVoice.subscribe === 'function') {
            voiceHooked = true;
            try {
                window.RemoteVoice.subscribe(() => {
                    updateVoiceStatus();
                });
            } catch (e) { }
        }
    }

    let controlHooked = false;
    window.addEventListener('online', updateControlStatus);
    window.addEventListener('offline', updateControlStatus);
    function hookControl() {
        if (controlHooked) return;
        if (window.RemoteControl && typeof window.RemoteControl.subscribe === 'function') {
            controlHooked = true;
            try {
                window.RemoteControl.subscribe(() => {
                    updateControlStatus();
                    updateVoiceStatus();
                    notifyControlSubscribers();
                });
            } catch (e) { }
        }
    }

    function bindTopbarPillScroll() {
        for (const strip of document.querySelectorAll('.topbar-pills')) {
            if (strip.dataset.rpdScrollBound) continue;
            strip.dataset.rpdScrollBound = '1';
            strip.addEventListener('scroll', () => {
                window.dispatchEvent(new Event('scroll'));
            }, { passive: true });
        }
    }

    let segSyncQueued = false;
    function scheduleSegmentedSync() {
        if (segSyncQueued) return;
        segSyncQueued = true;
        requestAnimationFrame(() => {
            segSyncQueued = false;
            syncSegmentedControls();
        });
    }

    window.rpdSyncSegmentedControls = syncSegmentedControls;

    document.addEventListener('click', e => {
        if (e.target && e.target.closest && e.target.closest('.theme-switch')) {
            scheduleSegmentedSync();
        }
    }, true);

    function observeRemoteNameHost() {
        const host = document.getElementById('rbwv-session-controls');
        if (!host || host.dataset.rpdRemoteNameObserved) return;
        host.dataset.rpdRemoteNameObserved = '1';
        new MutationObserver(() => {
            updateControlStatus();
        }).observe(host, { attributes: true, attributeFilter: ['data-remote-name'] });
    }

    window.addEventListener('resize', scheduleSegmentedSync);
    new MutationObserver(() => {
        refresh();
        markDesktopHost();
        updateDocumentTitle();
        updateVoiceStatus();
        observeRemoteNameHost();
        updateControlStatus();
        scheduleSegmentedSync();
        bindTopbarPillScroll();
        notifyControlSubscribers();
        hookVoice();
        hookControl();
    }).observe(document.body, { childList: true, subtree: true, characterData: true });


    window.rpdScrollTo = function (selector) {
        try {
            const el = document.querySelector(selector);
            if (el) el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        } catch (_) { }
    };

    window.rpdScrollIntoContainer = function (containerSelector, itemSelector) {
        try {
            const container = document.querySelector(containerSelector);
            const el = container ? container.querySelector(itemSelector) : document.querySelector(itemSelector);
            if (!el) return;
            if (container && container.scrollHeight > container.clientHeight) {
                const cRect = container.getBoundingClientRect();
                const eRect = el.getBoundingClientRect();
                if (eRect.top < cRect.top || eRect.bottom > cRect.bottom) {
                    const target = container.scrollTop + (eRect.top - cRect.top) - Math.max(0, (container.clientHeight - eRect.height) / 2);
                    container.scrollTo({ top: Math.max(0, target), behavior: 'smooth' });
                }
            } else {
                el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        } catch (_) { }
    };

    window.rpdSetIndeterminate = function (el, value) {
        try { if (el) el.indeterminate = !!value; }
        catch (_) { }
    };

    // Focuses and selects an input after the triggering click settles so a parent overlay with tabindex="0" cannot steal focus back.
    window.rpdFocusInput = function (el) {
        try {
            if (!el || !el.isConnected) return;
            const apply = () => {
                try {
                    if (!el.isConnected) return;
                    el.focus({ preventScroll: true });
                    if (typeof el.select === 'function') el.select();
                } catch (_) { }
            };
            apply();
            requestAnimationFrame(apply);
        } catch (_) { }
    };

    // The keyboard test lost focus. True when another window took it (Print Screen opens Snipping Tool, the Windows key the Start
    // menu): the keys go back to the test as soon as this window is active again. False when the person clicked elsewhere on the page.
    window.rpdRefocusOnReturn = function (el) {
        try {
            if (!el || document.hasFocus()) return false;
            window.addEventListener('focus', function () {
                try { if (el.isConnected) el.focus({ preventScroll: true }); } catch (_) { }
            }, { once: true });
            return true;
        } catch (_) { return false; }
    };

    refresh();
    markDesktopHost();
    updateDocumentTitle();
    updateVoiceStatus();
    updateControlStatus();
    scheduleSegmentedSync();
    bindTopbarPillScroll();
    hookVoice();
    hookControl();
})();

// Pointer test, Drag step: the box follows the pointer here in the page, not through .NET on every move (that lagged behind the
// cursor). .NET still gets the press on the box and the release on a target, which is what the test checks.
// The box moves with a transform and keeps its place in the layout, so the drop targets around it stay where they are (taking it out
// of the layout let the other target slide into its grid cell as soon as the drag started).
(function () {
    let drag = null;
    let lastHit = null;
    window.rpdConsumeDragHit = () => { const v = lastHit; lastHit = null; return v; };
    // The target a drag can end on: none when the box is held with the other button, which never counts, so nothing lights up.
    const targetKeyFor = (el, button) => {
        const id = el.getAttribute('data-testid') || '';
        if (id === 'pointer-box-left' && button === 0) return 'left';
        if (id === 'pointer-box-right' && button === 2) return 'right';
        return null;
    };
    const findDrop = key => key ? document.querySelector(`[data-testid="pointer-drop-${key}"]`) : null;
    const isOverDrop = (el, drop, x, y) => {
        if (!drop) return false;
        const t = drop.getBoundingClientRect();
        if (x >= t.left && x <= t.right && y >= t.top && y <= t.bottom) return true;
        const b = el.getBoundingClientRect();
        // Count any touching/overlapping contact between the dragged box and its drop target.
        const ow = Math.min(b.right, t.right) - Math.max(b.left, t.left);
        const oh = Math.min(b.bottom, t.bottom) - Math.max(b.top, t.top);
        return ow > 0 && oh > 0;
    };
    const clearHover = () => document.querySelectorAll('.ptr-drop-over').forEach(d => d.classList.remove('ptr-drop-over'));
    const end = (e) => {
        if (!drag) return;
        const { el, key, drop } = drag;
        const hit = e && e.type === 'pointerup' && isOverDrop(el, drop, e.clientX, e.clientY) ? key : null;
        lastHit = hit;
        drag = null;
        clearHover();
        // Keep the box where it was dropped when it landed on its target so it doesn't visibly snap back before Blazor
        // marks the target green and renders the landed box inside it. Only reset after a fallback delay if Blazor didn't accept the drop.
        const resetDelay = hit ? 1200 : 0;
        setTimeout(() => {
            if (!el.isConnected) return;
            el.classList.remove('ptr-dragging');
            el.style.transform = '';
        }, resetDelay);
    };
    // The app is zoomed on large screens (.app { zoom }), and an ancestor may be transformed, so a CSS translate is not the same as a
    // screen distance. Measure how far a 100px translate moves the box on screen and divide by that.
    const calibrate = (el, home) => {
        el.style.transform = 'translate(100px, 100px)';
        const b = el.getBoundingClientRect();
        el.style.transform = '';
        return { sx: (b.left - home.left) / 100 || 1, sy: (b.top - home.top) / 100 || 1 };
    };
    const place = (x, y) => {
        const tx = (x - drag.dx - drag.home.left) / drag.map.sx;
        const ty = (y - drag.dy - drag.home.top) / drag.map.sy;
        drag.el.style.transform = `translate(${tx}px, ${ty}px)`;
        if (drag.drop) drag.drop.classList.toggle('ptr-drop-over', isOverDrop(drag.el, drag.drop, x, y));
    };
    document.addEventListener('pointerdown', e => {
        const el = e.target instanceof Element ? e.target.closest('.ptr-box') : null;
        if (!el || drag) return;
        lastHit = null;
        el.style.transform = '';
        const home = el.getBoundingClientRect();
        el.classList.add('ptr-dragging');
        const key = targetKeyFor(el, e.button);
        drag = { el, id: e.pointerId, dx: e.clientX - home.left, dy: e.clientY - home.top, home, map: calibrate(el, home), key, drop: findDrop(key) };
        place(e.clientX, e.clientY);
    }, true);
    document.addEventListener('pointermove', e => {
        if (!drag || e.pointerId !== drag.id) return;
        if (!drag.el.isConnected) { drag = null; clearHover(); return; }
        place(e.clientX, e.clientY);
    }, true);
    document.addEventListener('pointerup', e => { if (drag && e.pointerId === drag.id) end(e); }, true);
    document.addEventListener('pointercancel', e => { if (drag && e.pointerId === drag.id) end(e); }, true);
})();

// A tap on a page that doesn't have control does nothing: RemoteBlazorWebView lays a transparent overlay
// (#__remote-mirror-overlay) over the page and drops the input. Say so, with a short beep and a note, so a technician on a
// phone doesn't think the page is stuck (#269). Throttled, so a run of taps gives one beep.
(function () {
    const OVERLAY_ID = '__remote-mirror-overlay';
    const QUIET_MS = 1500, NOTE_MS = 4000;
    let lastBeep = 0, audio = null, hideTimer = 0;

    function beep() {
        try {
            const Ctx = window.AudioContext || window.webkitAudioContext;
            if (!Ctx) return;
            audio = audio || new Ctx();
            if (audio.state === 'suspended') audio.resume();
            const osc = audio.createOscillator(), gain = audio.createGain(), t = audio.currentTime;
            osc.type = 'sine';
            osc.frequency.value = 440;
            gain.gain.setValueAtTime(0.0001, t);
            gain.gain.exponentialRampToValueAtTime(0.2, t + 0.01);
            gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.18);
            osc.connect(gain).connect(audio.destination);
            osc.start(t);
            osc.stop(t + 0.2);
        } catch { /* no audio here: the note still shows */ }
    }

    function readControlL10n() {
        const hostEl = document.getElementById('rbwv-session-controls');
        const raw = hostEl && hostEl.getAttribute('data-l10n');
        if (!raw) return {};
        try { return JSON.parse(raw) || {}; } catch { return {}; }
    }

    function message() {
        const l10n = readControlL10n();
        const fmt = (tpl, arg) => (tpl || '').replace('{0}', arg);
        const state = window.RemoteControl && typeof window.RemoteControl.getState === 'function' ? window.RemoteControl.getState() : null;
        if (state && state.restarting) return l10n.noteRestarting || 'The app is restarting. Wait a moment.';
        if (state && state.connectionState === 'disconnected') return l10n.noteDisconnected || 'The connection to this PC was lost.';
        const owner = state ? state.isOwner : !!(window.RemoteBlazor && window.RemoteBlazor.isOwner);
        const hostEl = document.getElementById('rbwv-session-controls');
        const who = (hostEl && hostEl.getAttribute('data-remote-name') || '').trim();
        return owner
            ? (who ? fmt(l10n.notePersonHasControl || '{0} has control. Take control to use the app here.', who) : (l10n.noteTechnicianHasControl || 'The technician has control. Take control to use the app here.'))
            : (l10n.noteWaitingForPerson || "You don't have control yet. The person at this PC needs to give it to you.");
    }

    function showNote() {
        let note = document.getElementById('rpd-no-control-note');
        if (!note) {
            note = document.createElement('div');
            note.id = 'rpd-no-control-note';
            note.className = 'rpd-no-control-note';
            note.setAttribute('role', 'status');
            note.setAttribute('data-testid', 'no-control-note');
            document.body.appendChild(note);
        }
        note.textContent = message();
        note.hidden = false;
        clearTimeout(hideTimer);
        hideTimer = setTimeout(() => { note.hidden = true; }, NOTE_MS);
    }

    document.addEventListener('pointerdown', e => {
        if (!(e.target instanceof Element) || e.target.id !== OVERLAY_ID) return;
        showNote();
        const now = Date.now();
        if (now - lastBeep < QUIET_MS) return;
        lastBeep = now;
        beep();
    }, true);
})();

// Keyboard test: keys are caught and lit here in the page, and .NET gets them in batches with at most one batch on its way. Sending
// every keydown and keyup through .NET (each one a render the browser had to apply and acknowledge) fell behind when a finger swept a
// row of keys, and the backlog looked like a hang. .NET still decides what counts; this only lights the caps at once and groups keys.
(function () {
    const MIN_GAP_MS = 40;
    const stateOf = zone => zone._rpdKb || (zone._rpdKb = {
        active: false, dotnet: null, pressed: new Set(), held: new Set(), fresh: [], peak: 0, last: null,
        dirty: false, sending: false, timer: 0, lastSent: 0, hooked: false,
    });
    // Whether the locks are on. A page can only read them from an input event, so they stay null until one arrives.
    const locks = { caps: null, num: null };
    const readLocks = e => {
        const caps = e.getModifierState('CapsLock'), num = e.getModifierState('NumLock');
        const changed = caps !== locks.caps || num !== locks.num;
        locks.caps = caps;
        locks.num = num;
        return changed;
    };
    // The click on Start tells them before the first key. Clicks a script replays carry no lock state.
    document.addEventListener('pointerdown', e => { if (e.isTrusted) readLocks(e); }, true);
    const codeOf = e => (e.code && e.code.trim()) || (e.key && e.key.trim()) || '';
    const paint = (zone, code) => {
        const s = zone._rpdKb;
        for (const cap of zone.querySelectorAll('[data-code]')) {
            if (code && cap.getAttribute('data-code') !== code) continue;
            const c = cap.getAttribute('data-code');
            cap.toggleAttribute('data-held', s.held.has(c));
            cap.toggleAttribute('data-hit', s.pressed.has(c));
        }
    };
    const schedule = zone => {
        const s = zone._rpdKb;
        s.dirty = true;
        if (s.sending || s.timer) return;
        const wait = Math.max(0, MIN_GAP_MS - (Date.now() - s.lastSent));
        s.timer = setTimeout(() => { s.timer = 0; flush(zone); }, wait);
    };
    const flush = zone => {
        const s = zone._rpdKb;
        if (!s.dirty || s.sending || !s.dotnet) return;
        s.dirty = false;
        s.sending = true;
        s.lastSent = Date.now();
        const batch = { pressed: s.fresh.splice(0), held: Array.from(s.held), peak: s.peak, last: s.last, capsLock: locks.caps, numLock: locks.num };
        let p;
        try { p = s.dotnet.invokeMethodAsync('OnKeysCaptured', batch); } catch (_) { p = Promise.resolve(); }
        Promise.resolve(p).catch(() => { }).finally(() => {
            s.sending = false;
            if (s.dirty) schedule(zone);
        });
    };
    const hook = zone => {
        const s = zone._rpdKb;
        if (s.hooked) return;
        s.hooked = true;
        // On the zone itself, and stopped there: the page's own key handlers on the zone are the fallback when this script isn't loaded.
        zone.addEventListener('keydown', e => {
            if (!s.active) return;
            e.preventDefault();
            e.stopPropagation();
            if (readLocks(e)) schedule(zone);
            const code = codeOf(e);
            if (!code) return;
            s.last = !e.code || (e.key && e.code.toLowerCase() === e.key.toLowerCase()) ? e.key : `${e.key} (${e.code})`;
            const wasHeld = s.held.has(code);
            s.held.add(code);
            if (s.held.size > s.peak) s.peak = s.held.size;
            if (!s.pressed.has(code)) { s.pressed.add(code); s.fresh.push(code); }
            // A key held down repeats: nothing new to tell .NET.
            if (wasHeld && e.repeat) return;
            paint(zone, code);
            schedule(zone);
        });
        zone.addEventListener('keyup', e => {
            if (!s.active) return;
            e.stopPropagation();
            if (readLocks(e)) schedule(zone);
            const code = codeOf(e);
            if (!code || !s.held.delete(code)) return;
            paint(zone, code);
            schedule(zone);
        });
        // The key-ups of keys held while another window was in front never arrive.
        zone.addEventListener('blur', () => { if (s.held.size) { s.held.clear(); paint(zone); } });
    };

    window.rpdKeyboardTest = {
        // Catches keys on the zone (active) or lets them through (not active). reset starts a new round: nothing lit, nothing counted.
        set: function (zone, dotnet, active, reset) {
            try {
                if (!zone) return false;
                const s = stateOf(zone);
                s.dotnet = dotnet;
                hook(zone);
                if (reset) {
                    s.pressed.clear(); s.fresh = []; s.peak = 0; s.last = null; s.dirty = false;
                    if (s.timer) { clearTimeout(s.timer); s.timer = 0; }
                }
                if (!active || reset) s.held.clear();
                s.active = !!active;
                paint(zone);
                if (s.active && locks.caps !== null) schedule(zone);
                return true;
            } catch (_) { return false; }
        },
        // After a new layout drew new caps.
        repaint: function (zone) { try { if (zone && zone._rpdKb) paint(zone); } catch (_) { } },
        // Short rising two-note chime when every key on the layout has been pressed (auto-pass).
        chime: function () {
            try {
                const Ctx = window.AudioContext || window.webkitAudioContext;
                if (!Ctx) return;
                const ctx = window._rpdKbAudio || (window._rpdKbAudio = new Ctx());
                if (ctx.state === 'suspended') ctx.resume();
                const now = ctx.currentTime;
                const notes = [[783.99, 0, 0.14], [1046.5, 0.11, 0.22]];
                for (const [freq, start, dur] of notes) {
                    const osc = ctx.createOscillator(), gain = ctx.createGain();
                    osc.type = 'sine';
                    osc.frequency.setValueAtTime(freq, now + start);
                    gain.gain.setValueAtTime(0.0001, now + start);
                    gain.gain.exponentialRampToValueAtTime(0.18, now + start + 0.015);
                    gain.gain.exponentialRampToValueAtTime(0.0001, now + start + dur);
                    osc.connect(gain).connect(ctx.destination);
                    osc.start(now + start);
                    osc.stop(now + start + dur + 0.02);
                }
            } catch (_) { }
        },
    };
})();
