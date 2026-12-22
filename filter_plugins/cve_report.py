"""Turn the results of all hosts into one short report, grouped by what to do."""
import datetime
import html


def plural(n, word):
    return '%d %s%s' % (n, word, '' if n == 1 else 's')


def cve_details(findings):
    return ['%s: %s (CVSS %s) %s %s%s' % (f['status'], f['cve'], f['cvss'] or 'n/a', f['package'], f['installed'],
                                          ' -> ' + f['fixed'] if f['fixed'] else '') for f in findings]


def cve_report(results, checked=0, title='CVE report', today=None):
    today = today or datetime.date.today().isoformat()
    reboot, update, leftover, pro = [], {}, {}, {}
    releases, unreachable, foreign, waiting = {}, [], [], []
    attention = set()
    for r in results:
        host, res = r['host'], r.get('result') or {}
        if 'groups' not in res:
            attention.add(host)
            if r.get('release'):
                releases.setdefault(r['release'], []).append(host)
            else:
                unreachable.append(host)
            continue
        if res.get('third_party'):
            foreign.append(host)
        if res['counts'].get('no_fix'):
            waiting.append(host)
        for g in res['groups']:
            n = len(g['cves'])
            if g['status'] == 'reboot_required':
                reboot.append((n, host))
            elif g['status'] == 'update_available':
                update.setdefault((g['package'], g['fixed']), []).append((n, host))
            elif g['status'] == 'leftover':
                names = ', '.join(g['names'][:3]) + (', ...' if len(g['names']) > 3 else '')
                leftover.setdefault((g['package'], g['installed'], names), []).append((n, host))
            elif g['status'] == 'pro_required':
                pro.setdefault(g['package'], []).append((n, host))
                continue
            else:
                continue
            attention.add(host)

    def hosts(items):
        return ', '.join(sorted((h for dummy, h in items), key=str.lower))

    def cves(items):
        return plural(max(n for n, dummy in items), 'CVE')

    sections = []
    if update:
        sections.append(('UPDATE', 'a fixed package is ready to install', [
            ('%s to %s (%s)' % (p, v, cves(i)), hosts(i)) for (p, v), i in sorted(update.items())]))
    if reboot:
        reboot.sort(key=lambda x: (-x[0], x[1].lower()))
        sections.append(('REBOOT', 'the fixed kernel is installed but not running', [
            (plural(len(reboot), 'host') + ', most CVEs first', ', '.join('%s (%d)' % (h, n) for n, h in reboot))]))
    if leftover:
        sections.append(('REMOVE OR REPLACE', 'vulnerable, and no repository on the host updates it any more', [
            ('%s %s (%s): %s' % (p, v, cves(i), names), hosts(i)) for (p, v, names), i in sorted(leftover.items())]))
    if releases or unreachable:
        lines = [('%s has no security data, upgrade (%s)' % (r, plural(len(h), 'host')), ', '.join(sorted(h, key=str.lower)))
                 for r, h in sorted(releases.items())]
        if unreachable:
            lines.append(('Not reachable (%s)' % plural(len(unreachable), 'host'), ', '.join(sorted(unreachable, key=str.lower))))
        sections.append(('NOT CHECKED', 'nothing is known about these hosts', lines))
    if pro:
        sections.append(('UBUNTU PRO', 'the fix is only published for Ubuntu Pro', [
            ('%s (%s)' % (p, cves(i)), hosts(i)) for p, i in sorted(pro.items())]))

    total = len(results)
    subject = '%s: %d of %d hosts need attention' % (title, len(attention), total) if attention \
        else '%s: all %d hosts OK' % (title, total)
    notes = ['%s checked on %s.' % (plural(checked, 'critical CVE'), today)]
    if waiting:
        notes.append('CVEs without a fix yet: on %s, nothing to do.' % plural(len(waiting), 'host'))
    if foreign:
        notes.append('Sury/PPA packages are not judged, update them separately: %s.' % ', '.join(sorted(foreign, key=str.lower)))

    text = [subject, '']
    body = ['<h2>%s</h2>' % html.escape(subject)]
    for name, why, lines in sections:
        text.append('%s - %s' % (name, why))
        body.append('<h3>%s <small style="font-weight:normal">%s</small></h3><ul>' % (html.escape(name), html.escape(why)))
        for what, where in lines:
            text += ['  * ' + what, '    ' + where]
            body.append('<li><b>%s</b><br>%s</li>' % (html.escape(what), html.escape(where)))
        text.append('')
        body.append('</ul>')
    text += notes
    body.append('<p style="color:#555">%s</p>' % '<br>'.join(html.escape(n) for n in notes))
    return {'subject': subject, 'sections': sections, 'notes': notes, 'text': '\n'.join(text),
            'html': '<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px">%s</div>' % ''.join(body)}


class FilterModule(object):
    def filters(self):
        return {'cve_report': cve_report, 'cve_details': cve_details}
