#!/usr/bin/python
"""Compare installed Debian/Ubuntu packages with fixed versions. Read-only."""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: cve_check
short_description: Check installed packages against CVE definitions
description:
  - Compares the source version of every installed package with the version that fixes each CVE.
  - Runs dpkg-query and dpkg --compare-versions only. Changes nothing and needs no root.
options:
  checks:
    description: List of {cve, cvss, entries}, where an entry is {source, channel, fixed}.
    type: list
    elements: dict
    required: true
'''

RETURN = r'''
groups:
  description: Findings combined per package, installed version and status, with the version that fixes them all.
  returned: always
  type: list
findings:
  description: One item per vulnerable package and CVE.
  returned: always
  type: list
counts:
  description: Number of CVEs per status.
  returned: always
  type: dict
third_party:
  description: Installed source packages from Sury or a PPA, which cannot be judged.
  returned: always
  type: list
kernel:
  description: The running kernel's package, or null when dpkg does not manage it.
  returned: always
  type: dict
'''

import os
import re

from ansible.module_utils.basic import AnsibleModule

# Worst first: a CVE that hits several packages counts under its first match.
ORDER = ['update_available', 'reboot_required', 'leftover', 'pro_required', 'no_fix', 'unknown', 'patched', 'not_affected']
KERNEL_BINARY = re.compile(r'^linux-(image|modules|headers|libc-dev|tools|cloud-tools|buildinfo|perf|kbuild)')
# Sury and PPA builds have their own version line, so distro fixes say nothing about them.
# Sury uses 8.3.6-1+ubuntu24.04.1+deb.sury.org+1 and 8.3.6-1+0~20260101.50+debian12~1.gbp0a1b2c.
THIRD_PARTY = re.compile(r'sury|ppa|\+0~\d{8}\.\d+\+(debian|ubuntu)')
FORMAT = '${db:Status-Abbrev}\t${Package}\t${source:Package}\t${source:Version}\t${Version}\n'


def kernel_source(source):
    """linux-signed-hwe-6.8 -> linux-hwe-6.8, linux-signed-amd64 -> linux"""
    if source.startswith('linux-signed'):
        source = 'linux' + source[len('linux-signed'):]
        source = re.sub(r'-(amd64|arm64|i386)$', '', source)
    return source


def installed_packages(module):
    dummy, out, dummy2 = module.run_command(['dpkg-query', '-W', '-f', FORMAT], check_rc=True)
    packages = {}
    for line in out.splitlines():
        status, name, source, source_version, version = line.split('\t')
        if status[1:2] in ('n', 'c'):  # not installed, or only config files left
            continue
        packages[name] = (source, source_version, version)
    return packages


def main():
    module = AnsibleModule(
        argument_spec=dict(checks=dict(type='list', elements='dict', required=True)),
        supports_check_mode=True)
    packages = installed_packages(module)

    # Old kernels stay installed next to the new one, so only the running one counts.
    release = os.uname()[2]
    kernel = None
    for name in ('linux-image-' + release, 'linux-image-unsigned-' + release, 'linux-modules-' + release):
        if name in packages:
            source, dummy, version = packages[name]
            kernel = dict(source=kernel_source(source), version=version, release=release)
            break
    kernel_installed = set()
    sources = {}  # source package -> version -> installed binary packages
    for name, (source, source_version, version) in packages.items():
        if KERNEL_BINARY.match(name) and source.startswith('linux'):
            if kernel and name.startswith('linux-image-') and kernel_source(source) == kernel['source']:
                kernel_installed.add(version)
            continue
        sources.setdefault(source, {}).setdefault(source_version, []).append(name)

    third_party = dict((s, sorted(v)) for s, v in sources.items() if any(THIRD_PARTY.search(x) for x in v))

    cache = {}

    def at_least(version, fixed):
        key = (version, fixed)
        if key not in cache:
            rc, dummy, err = module.run_command(['dpkg', '--compare-versions', version, 'ge', fixed])
            if rc not in (0, 1):
                module.fail_json(msg='dpkg could not compare %s with %s: %s' % (version, fixed, err))
            cache[key] = rc == 0
        return cache[key]

    def evaluate(version, entries):
        """Return (status, fixed version) for one installed version."""
        # FIPS builds have their own version line; comparing across lines is meaningless.
        fips = 'fips' in version.lower()
        pool = [e for e in entries if e['channel'].startswith('fips') == fips]
        if not pool:
            return 'unknown', None
        standard = [e for e in pool if e['channel'] in ('main', 'pro')]
        pool = standard or pool
        fixes = [e for e in pool if e['fixed']]
        if any(at_least(version, e['fixed']) for e in fixes):
            return 'patched', None
        for e in fixes:
            if e['channel'] in ('main', 'nvidia-bluefield'):
                return 'update_available', e['fixed']
        if fixes:
            return 'pro_required', fixes[0]['fixed']
        return 'no_fix', None

    def without_repository(names):
        """Installed packages that no configured repository offers, such as those left by a release upgrade."""
        rc, out, dummy = module.run_command(['apt-cache', 'policy'] + names, environ_update=dict(LC_ALL='C'))
        offered, current = set(), None
        for line in out.splitlines() if rc == 0 else []:
            if line and not line[0].isspace():
                current = line.rstrip(':')
            elif re.match(r'^\s+-?\d+ (?!/var/lib/dpkg/status)\S+', line):
                offered.add(current)
        return [n for n in names if n not in offered]

    # Without package lists every package would look abandoned.
    apt_usable = 'base-files' in packages and not without_repository(['base-files'])
    abandoned = {}

    def is_leftover(source, version):
        key = (source, version)
        if key not in abandoned:
            names = sorted(sources[source][version])
            abandoned[key] = without_repository(names) if apt_usable else []
        return bool(abandoned[key])

    findings = []
    counts = dict((s, 0) for s in ORDER)
    for check in module.params['checks']:
        by_source = {}
        for e in check['entries']:
            by_source.setdefault(e['source'], []).append(e)
        statuses = set()
        for source, entries in by_source.items():
            if kernel and source == kernel['source']:
                versions, is_kernel = [kernel['version']], True
            elif (source == 'linux' and not kernel) or source in third_party:
                statuses.add('unknown')
                continue
            else:
                versions, is_kernel = sorted(sources.get(source, [])), False
            for version in versions:
                status, fixed = evaluate(version, entries)
                if is_kernel and status in ('update_available', 'pro_required') and \
                        any(at_least(v, fixed) for v in kernel_installed):
                    status = 'reboot_required'
                if not is_kernel and status == 'update_available' and is_leftover(source, version):
                    status = 'leftover'
                statuses.add(status)
                if status not in ('patched',):
                    findings.append(dict(cve=check['cve'], cvss=check.get('cvss'), package=source,
                                         installed=version, fixed=fixed, status=status))
        counts[next((s for s in ORDER if s in statuses), 'not_affected')] += 1

    findings.sort(key=lambda f: (ORDER.index(f['status']), -(f['cvss'] or 0), f['cve']))
    groups = {}
    for f in findings:
        g = groups.setdefault((f['status'], f['package'], f['installed']), dict(
            status=f['status'], package=f['package'], installed=f['installed'], fixed=f['fixed'], cves=[],
            names=abandoned.get((f['package'], f['installed']), []) if f['status'] == 'leftover' else []))
        g['cves'].append(f['cve'])
        if f['fixed'] and not at_least(g['fixed'], f['fixed']):
            g['fixed'] = f['fixed']
    groups = sorted(groups.values(), key=lambda g: (ORDER.index(g['status']), g['package'], g['installed']))

    module.exit_json(changed=False, groups=groups, findings=findings, counts=counts, kernel=kernel,
                     third_party=['%s %s' % (s, v) for s in sorted(third_party) for v in third_party[s]])


if __name__ == '__main__':
    main()
