// The admin panel's behaviour: plain JavaScript, no build step, and every
// page still works without it (forms submit, links go).
//
// - A form or a button marked data-confirm asks first, in the layout's
//   <dialog>. "{chosen}" in its words becomes what is ticked ("3 removals").
// - A submitted form's button says it is working and can't be pressed twice.
// - <time data-relative> reads "5 minutes ago"; the exact time stays in its title.
// - Lists with checkboxes ([data-selection]): choose all, a count, buttons
//   that need a choice, and "choose all that match" across pages.
// - A <select data-autosubmit> submits its form when changed.
// - The settings page previews a choice before it is saved.
// - Messages can be dismissed.

(() => {
    'use strict';

    const dialog = document.getElementById('confirm-dialog');
    function confirmFirst(source) {
        const title = withChoice(source.dataset.confirm, source);
        if (!dialog || typeof dialog.showModal !== 'function') {
            return Promise.resolve(window.confirm(title));
        }
        const danger = source.dataset.confirmTone === 'danger';
        const button = dialog.querySelector('#confirm-button');
        dialog.querySelector('#confirm-title').textContent = title;
        dialog.querySelector('#confirm-body').textContent = source.dataset.confirmBody || '';
        dialog.querySelectorAll('[data-confirm-icon]').forEach((icon) => {
            icon.hidden = icon.dataset.confirmIcon !== (danger ? 'danger' : 'plain');
        });
        button.textContent = source.dataset.confirmAction || 'Continue';
        button.className = danger ? 'btn btn-stop' : 'btn btn-primary';
        dialog.returnValue = '';
        dialog.showModal();
        // The safe choice has focus.
        dialog.querySelector('button[value="cancel"]').focus();
        return new Promise((resolve) => {
            dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
        });
    }

    function markBusy(form, submitter) {
        const button = submitter || form.querySelector('button[type="submit"], button:not([type])');
        if (!button) return;
        if (button.dataset.busyLabel) button.textContent = button.dataset.busyLabel;
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
    }

    // Submits as the pressed button would have: its name and value, and
    // where it posts to. form.submit() alone would send neither.
    function submitAs(form, submitter) {
        if (submitter) {
            if (submitter.name) {
                const sent = document.createElement('input');
                sent.type = 'hidden';
                sent.name = submitter.name;
                sent.value = submitter.value;
                sent.dataset.sentFor = 'submitter';
                form.append(sent);
            }
            if (submitter.hasAttribute('formaction')) form.action = submitter.formAction;
        }
        form.dataset.submitting = 'yes';
        markBusy(form, submitter);
        form.submit();
    }

    document.addEventListener('submit', async (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || form.method === 'dialog') return;
        if (form.dataset.submitting === 'yes') {
            event.preventDefault();
            return;
        }
        const submitter = event.submitter;
        const asks = submitter && submitter.dataset.confirm ? submitter : form.dataset.confirm ? form : null;
        if (asks) {
            event.preventDefault();
            if (await confirmFirst(asks)) submitAs(form, submitter);
            return;
        }
        form.dataset.submitting = 'yes';
        // After the event, so the pressed button's value is still sent.
        setTimeout(() => markBusy(form, submitter), 0);
    });

    // A page restored from the back-forward cache comes back usable.
    window.addEventListener('pageshow', (event) => {
        if (!event.persisted) return;
        document.querySelectorAll('form').forEach((form) => delete form.dataset.submitting);
        document.querySelectorAll('[data-sent-for]').forEach((sent) => sent.remove());
        document.querySelectorAll('button[aria-busy="true"]').forEach((button) => {
            button.disabled = false;
            button.removeAttribute('aria-busy');
        });
        document.querySelectorAll('[data-selection]').forEach(refreshSelection);
    });

    // Relative times.
    const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
    const units = [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60]];
    function ago(date) {
        const seconds = (date.getTime() - Date.now()) / 1000;
        for (const [unit, size] of units) {
            if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit);
        }
        return 'just now';
    }
    function refreshTimes() {
        document.querySelectorAll('time[data-relative]').forEach((element) => {
            const date = new Date(element.getAttribute('datetime'));
            if (!Number.isNaN(date.getTime())) element.textContent = ago(date);
        });
    }
    refreshTimes();
    setInterval(refreshTimes, 30000);

    // Lists with checkboxes. A list is a [data-selection] element holding
    // [data-select-item] checkboxes, and optionally: [data-select-all],
    // [data-selection-count], buttons marked [data-selection-needed], and
    // the "all that match" line ([data-select-everything]) with its input.
    function counted(count, noun) {
        return `${count} ${noun}${count === 1 ? '' : 's'}`;
    }

    function choice(list) {
        const items = [...list.querySelectorAll('[data-select-item]')];
        const chosen = items.filter((item) => item.checked).length;
        const everything = list.querySelector('[data-select-everything-input]');
        const all = everything && !everything.disabled;
        const noun = list.dataset.selectionNoun || 'record';
        return {
            items,
            chosen,
            all,
            count: all ? Number(list.dataset.selectionTotal) : chosen,
            label: all ? `all ${counted(Number(list.dataset.selectionTotal), noun)}` : counted(chosen, noun),
        };
    }

    // "{chosen}" in a question becomes what its list has ticked.
    function withChoice(text, source) {
        if (!text.includes('{chosen}')) return text;
        const list = source.closest('[data-selection]') || source.form?.closest('[data-selection]');
        return text.replace('{chosen}', list ? choice(list).label : 'these');
    }

    function refreshSelection(list) {
        const boxes = [...list.querySelectorAll('[data-select-item]')];
        const whole = boxes.length > 0 && boxes.every((box) => box.checked);
        const everything = list.querySelector('[data-select-everything]');
        const input = list.querySelector('[data-select-everything-input]');
        // "All that match" holds only while the whole page stays ticked.
        if (input && !whole) input.disabled = true;
        const { chosen, count, label } = choice(list);

        list.querySelectorAll('[data-selection-count]').forEach((element) => {
            element.dataset.idle = element.dataset.idle || element.textContent;
            element.textContent = count === 0 ? element.dataset.idle : `${label[0].toUpperCase()}${label.slice(1)} chosen`;
        });
        list.querySelectorAll('[data-selection-needed]').forEach((button) => {
            if (button.getAttribute('aria-busy') !== 'true') button.disabled = chosen === 0;
        });
        const selectAll = list.querySelector('[data-select-all]');
        if (selectAll) {
            selectAll.checked = whole;
            selectAll.indeterminate = chosen > 0 && !whole;
        }
        if (everything) {
            everything.hidden = !whole;
            const toggle = everything.querySelector('[data-select-everything-toggle]');
            const text = everything.querySelector('[data-select-everything-text]');
            const on = input && !input.disabled;
            if (toggle) toggle.textContent = on ? toggle.dataset.off : toggle.dataset.on;
            if (text) {
                text.dataset.page = text.dataset.page || text.textContent;
                text.textContent = on ? `All ${list.dataset.selectionTotal} that match are chosen.` : text.dataset.page;
            }
        }
    }

    document.querySelectorAll('[data-selection]').forEach((list) => {
        list.addEventListener('change', (event) => {
            if (event.target.matches('[data-select-all]')) {
                list.querySelectorAll('[data-select-item]').forEach((item) => { item.checked = event.target.checked; });
            }
            if (event.target.matches('[data-select-all], [data-select-item]')) refreshSelection(list);
        });
        list.addEventListener('click', (event) => {
            if (!event.target.closest('[data-select-everything-toggle]')) return;
            const input = list.querySelector('[data-select-everything-input]');
            if (input) input.disabled = !input.disabled;
            refreshSelection(list);
        });
        refreshSelection(list);
    });

    // Filters that apply as soon as they change; their button is only for
    // pages without this script.
    document.querySelectorAll('select[data-autosubmit]').forEach((select) => {
        select.form?.querySelectorAll('[data-autosubmit-fallback]').forEach((button) => { button.hidden = true; });
        select.addEventListener('change', () => select.form?.requestSubmit ? select.form.requestSubmit() : select.form?.submit());
    });

    // The settings page shows a choice at once, before it is saved: the
    // colour mode, greys, navigation colour and density are attributes on
    // <html>, and the accent is four custom properties (see admin.css).
    const root = document.documentElement;
    function channels(colour) {
        const match = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(colour || '');
        return match ? match.slice(1).map((pair) => parseInt(pair, 16)) : null;
    }
    // Dark text on a light colour, white on a dark one.
    function on(colour) {
        const [red, green, blue] = colour.map((channel) => {
            const value = channel / 255;
            return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue > 0.179 ? '#171615' : '#ffffff';
    }
    function previewAccent(colour) {
        const accent = channels(colour);
        const names = ['--accent', '--accent-dark', '--on-accent', '--on-accent-dark'];
        if (!accent) {
            names.forEach((name) => root.style.removeProperty(name));
            return;
        }
        // Lifted towards white for a dark page, as the server does.
        const lifted = accent.map((channel) => channel + Math.floor((255 - channel) / 5) * 2);
        const hex = (channel) => Math.round(channel).toString(16).padStart(2, '0');
        root.style.setProperty('--accent', colour);
        root.style.setProperty('--accent-dark', `#${lifted.map(hex).join('')}`);
        root.style.setProperty('--on-accent', on(accent));
        root.style.setProperty('--on-accent-dark', on(lifted));
    }
    function preview(input) {
        if (input.dataset.preview !== 'accent') {
            if (input.checked) root.dataset[input.dataset.preview] = input.value;
            return;
        }
        const form = input.form;
        const chosen = form.querySelector('input[name="accent"]:checked');
        if (!chosen) return;
        previewAccent(chosen.value === 'custom' ? form.elements.accent_custom.value : chosen.value);
    }
    // A control that implies a choice makes it: picking a colour or a file
    // chooses "your own" (data-chooses="name:value").
    function choose(input) {
        const [name, value] = (input.dataset.chooses || '').split(':');
        const radio = name && input.form?.querySelector(`input[name="${name}"][value="${value}"]`);
        if (radio) radio.checked = true;
    }
    for (const type of ['input', 'change']) {
        document.addEventListener(type, (event) => {
            const input = event.target;
            if (!(input instanceof HTMLInputElement)) return;
            if (input.dataset.chooses) choose(input);
            if (input.dataset.preview) preview(input);
        });
    }

    // Dismissible messages.
    document.addEventListener('click', (event) => {
        const dismiss = event.target.closest?.('[data-dismiss]');
        if (dismiss) dismiss.parentElement.remove();
    });
})();
