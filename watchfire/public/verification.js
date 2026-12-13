// The verification page's file check: plain JavaScript, no build step.
//
// The file never leaves the visitor's device. Its SHA-256 is worked out
// here and only that is sent, to POST /file-checks, which answers with
// where the certificate stands. What each outcome says is a <template> in
// resources/views/site/verification.html (id="result-…"): change the words
// there.

(() => {
    'use strict';

    const zone = document.querySelector('[data-dropzone]');
    const result = document.getElementById('result');
    if (!zone || !result) return;
    // A file may be dropped anywhere on the card, the answer included.
    const area = zone.closest('[data-drop-area]') || zone;
    const input = zone.querySelector('input[type="file"]');
    const LARGEST = 50 * 1024 * 1024;

    // Shows one outcome in the box's place, with the file's name and the
    // certificate's page, so the page stays the height it was.
    function show(outcome, fill = {}) {
        const template = document.getElementById(`result-${outcome}`);
        if (!template) return;
        result.replaceChildren(template.content.cloneNode(true));
        zone.hidden = true;
        for (const [name, value] of Object.entries(fill)) {
            result.querySelectorAll(`[data-fill="${name}"]`).forEach((element) => { element.textContent = value; });
            result.querySelectorAll(`[data-href="${name}"]`).forEach((element) => { element.href = value; });
        }
    }

    async function fingerprint(file) {
        const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
        return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
    }

    async function check(file) {
        if (!file) return;
        const named = { file: file.name };
        if (file.type !== 'application/pdf' && !/\.pdf$/i.test(file.name)) return show('not-pdf', named);
        if (file.size > LARGEST) return show('too-large', named);
        // Only there on a secure address (https, or this machine itself).
        if (!window.crypto || !crypto.subtle) return show('unsupported');

        show('checking', named);
        try {
            const response = await fetch('/file-checks', {
                method: 'POST',
                headers: { 'content-type': 'application/json', accept: 'application/json' },
                body: JSON.stringify({ sha256: await fingerprint(file) }),
            });
            if (response.status === 429) return show('busy');
            if (!response.ok) throw new Error(`The check answered ${response.status}`);
            const found = await response.json();
            const stands = ['valid', 'revoked', 'expired'].includes(found.result);
            // Only ever a page of this site.
            const page = stands && String(found.page).startsWith('/verified-certificates/') ? found.page : '';
            show(stands ? found.result : 'not-found', { ...named, page });
        } catch {
            show('failed', named);
        }
    }

    // "Check another file" brings the box back.
    result.addEventListener('click', (event) => {
        if (!event.target.closest('[data-again]')) return;
        result.replaceChildren();
        zone.hidden = false;
        input.focus();
    });

    input.addEventListener('change', () => {
        check(input.files[0]);
        // So that choosing the same file again checks it again.
        input.value = '';
    });

    // Dragging over the box and its children fires enter and leave for
    // each of them: count them, so the box stays lit until the file has
    // really left it.
    let over = 0;
    function lit(on) {
        // The answer steps aside for the box while a file is over the card.
        if (on && zone.hidden) {
            result.replaceChildren();
            zone.hidden = false;
        }
        zone.toggleAttribute('data-dragging', on);
        zone.querySelector('[data-idle]')?.classList.toggle('hidden', on);
        zone.querySelector('[data-over]')?.classList.toggle('hidden', !on);
    }
    area.addEventListener('dragenter', (event) => {
        event.preventDefault();
        over += 1;
        lit(true);
    });
    area.addEventListener('dragover', (event) => {
        event.preventDefault();
        event.dataTransfer.dropEffect = 'copy';
    });
    area.addEventListener('dragleave', () => {
        over = Math.max(0, over - 1);
        if (over === 0) lit(false);
    });
    area.addEventListener('drop', (event) => {
        event.preventDefault();
        over = 0;
        lit(false);
        check(event.dataTransfer.files[0]);
    });

    // A file dropped beside the box would otherwise open in the browser
    // and take the visitor off the page.
    for (const type of ['dragover', 'drop']) {
        window.addEventListener(type, (event) => {
            if (!area.contains(event.target)) event.preventDefault();
        });
    }
})();
