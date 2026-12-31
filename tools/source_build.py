"""Build paired upstream revisions in isolated, offline compiler containers.

Recipes are trusted repository code, not commands from a CVE advisory. The
caller provisions compiler images; builds use their resolved immutable IDs.
The manifest is discovery evidence, not a production admission decision.
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from factory.hashing import sha256_file
from factory.signature_identity import CVE_ID

TOOLCHAINS = {
    name: name for name in ('gcc-12', 'gcc-14', 'clang-16', 'clang-19')
}
OPTIMIZATIONS = ('-O1', '-O2', '-O3', '-Os')
POSITIONS = {'pic': '-fPIC', 'pie': '-fPIE', 'nopie': '-fno-pie -fno-PIC'}
_SHA = re.compile(r'[0-9a-f]{40}\Z')
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
_SAFE_NAME = re.compile(r'[A-Za-z0-9_.-]+\Z')
RECIPES = Path(__file__).resolve().parent / 'recipes'


class BuildError(ValueError):
    pass


def run(args, *, cwd=None, timeout=600):
    return subprocess.run([str(x) for x in args],
                          cwd=cwd,
                          check=True,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          timeout=timeout).stdout


def run_with_retry(args, *, timeout, attempts=2, reset=None):
    """Retry a compiler/emulator crash, never an ordinary build failure."""
    if attempts < 1:
        raise ValueError('attempts must be positive')
    for attempt in range(attempts):
        try:
            return run(args, timeout=timeout)
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or b'').decode(errors='replace').lower()
            crash = exc.returncode in (-11, 139) or any(
                marker in stderr
                for marker in ('qemu: uncaught target signal 11',
                               'internal compiler error: segmentation fault',
                               'segmentation fault (core dumped)'))
            if not crash or attempt == attempts - 1:
                raise
            if reset is not None:
                reset()


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def relative_path(value):
    if not isinstance(value, str) or not value:
        raise BuildError('archive path must be a nonempty string')
    path = PurePosixPath(value)
    if (path.is_absolute() or '..' in path.parts or path.as_posix() != value or
            value == '.' or '\x00' in value or '\\' in value):
        raise BuildError(f'unsafe archive path: {value}')
    return path


def validate_spec(spec, recipe):
    if not isinstance(spec, dict) or not CVE_ID.fullmatch(
            str(spec.get('cve', ''))):
        raise BuildError('invalid CVE ID')
    if not _SHA.fullmatch(str(spec.get('fix_commit', ''))):
        raise BuildError('fix_commit must be a full lowercase Git SHA')
    if ('affected_commit' in spec and
            not _SHA.fullmatch(str(spec['affected_commit']))):
        raise BuildError('affected_commit must be a full lowercase Git SHA')
    if not _SAFE_NAME.fullmatch(str(spec.get(
            'recipe', ''))) or spec['recipe'] in ('.', '..'):
        raise BuildError('invalid recipe name')
    if not isinstance(recipe, dict) or recipe.get('name') != spec['recipe']:
        raise BuildError('recipe name mismatch')
    if (not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',
                         str(recipe.get('repository', ''))) or
            any(part in ('.', '..')
                for part in recipe['repository'].split('/'))):
        raise BuildError('recipe must identify an upstream GitHub repository')
    if not isinstance(
            recipe.get('build'), list) or not recipe['build'] or not all(
                isinstance(x, str) and x.strip() for x in recipe['build']):
        raise BuildError('recipe needs build commands')
    archives = recipe.get('archives')
    if (not isinstance(archives, list) or not archives or
            not all(isinstance(a, str) for a in archives) or
            len(set(archives)) != len(archives)):
        raise BuildError('recipe needs unique archive paths')
    link_flags = recipe.get('link_flags', [])
    if (not isinstance(link_flags, list) or
            not all(isinstance(flag, str) and flag for flag in link_flags)):
        raise BuildError('recipe link_flags must be a list of arguments')
    for path in archives:
        relative_path(path)
        if not path.endswith('.a'):
            raise BuildError('recipe outputs must be static archives')
    for field, allowed in [('toolchains', TOOLCHAINS),
                           ('optimizations', OPTIMIZATIONS),
                           ('positions', POSITIONS)]:
        values = spec.get(field)
        if not isinstance(values, list) or not values or not all(
                isinstance(v, str) and v in allowed for v in values) or len(
                    set(values)) != len(values):
            raise BuildError(f'invalid or duplicate {field}')


def revisions(repo, fixed, affected=None):
    if not _SHA.fullmatch(fixed):
        raise BuildError('fix must identify an exact Git commit')
    if affected is None:
        line = run(
            ['git', '-C', repo, 'rev-list', '--parents', '-n', '1',
             fixed]).decode().split()
        if len(line) != 2 or line[0] != fixed or not _SHA.fullmatch(line[1]):
            raise BuildError('provide affected_commit for a merge or root fix')
        affected = line[1]
    if not _SHA.fullmatch(affected) or affected == fixed:
        raise BuildError('affected and fixed must be distinct exact commits')
    for commit in (affected, fixed):
        actual = run([
            'git', '-C', repo, 'rev-parse', '--verify', f'{commit}^{{commit}}'
        ]).decode().strip()
        if actual != commit:
            raise BuildError('build revision does not identify a commit')
    run(['git', '-C', repo, 'merge-base', '--is-ancestor', affected, fixed])
    return affected, fixed


def export(repo, revision, target):
    target.mkdir()
    # git archive excludes .git and ignores dirty worktree content. Reject
    # unsafe paths/links and gitlinks rather than building an incomplete tree.
    tree = run(['git', '-C', repo, 'ls-tree', '-r',
                revision]).decode(errors='replace')
    if any(row.startswith('160000 ') for row in tree.splitlines()):
        raise BuildError('upstream submodules require an explicit recipe')
    with tempfile.TemporaryFile() as stream:
        subprocess.run(
            ['git', '-C',
             str(repo), 'archive', '--format=tar', revision],
            stdout=stream,
            stderr=subprocess.PIPE,
            check=True,
            timeout=120)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            archive.extractall(target, filter='data')


def image_id(image):
    result = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
                 timeout=30).decode().strip()
    if not _DIGEST.fullmatch(result):
        raise BuildError('docker image does not have a valid immutable ID')
    return result


def host_link_command(position, archive_paths, link_flags, host_source, output):
    """Link all component code without executing the resulting specimen."""
    import shlex
    args = [
        "-no-pie" if position == "nopie" else "-pie", host_source,
        "-Wl,--whole-archive", *archive_paths, "-Wl,--no-whole-archive",
        *link_flags, "-o", output
    ]
    return '"$CC" $CFLAGS ' + shlex.join(args)


def check_host(path, position):
    with path.open('rb') as stream:
        header = stream.read(20)
    expected_type = 2 if position == 'nopie' else 3
    if (len(header) != 20 or header[:6] != b'\x7fELF\x02\x01' or
            int.from_bytes(header[16:18], 'little') != expected_type or
            int.from_bytes(header[18:20], 'little') != 62):
        raise BuildError('linked host does not match the requested ELF lane')


def container_args(image, source, output, compiler, flags, commands, archives,
                   position, link_flags):
    # Only the output directory is writable on the host. No Docker socket,
    # credentials or network. A non-root identity is mandatory in the worker.
    import shlex
    # These paths belong to the container's private tmpfs.
    host_source = '/tmp/vi-host.c'  # nosec B108
    tmpfs = '/tmp:rw,exec,nosuid,nodev,size=3g'  # nosec B108
    script = [
        'mkdir /tmp/source', 'cp -a /src/. /tmp/source/', 'cd /tmp/source',
        '"$CC" --version > /out/compiler.txt',
        '"$CC" -dumpmachine > /out/target.txt',
        ('\"$CC\" -dumpfullversion -dumpversion > /out/version.txt'
         if compiler.startswith('gcc-') else
         '"$CC" -dumpversion > /out/version.txt'),
        'sha256sum "$(readlink -f "$(command -v "$CC")")" > /out/compiler.sha256',
        *commands
    ]
    for index, name in enumerate(archives):
        script += [
            f'test -f {shlex.quote(name)}',
            f'cp -- {shlex.quote(name)} /out/archive-{index}.a'
        ]
    script += [
        "printf '%s\\n' 'int main(void) { return 0; }' > " +
        shlex.quote(host_source),
        host_link_command(position,
                          [f'/out/archive-{i}.a' for i in range(len(archives))],
                          link_flags, host_source, '/out/host')
    ]
    uid, gid = os.getuid(), os.getgid()
    if uid == 0:
        raise BuildError('run source_build as an unprivileged user')
    return [
        'docker', 'run', '--rm', '--pull=never', '--platform=linux/amd64',
        '--network=none', '--read-only', '--cap-drop=ALL',
        '--security-opt=no-new-privileges=true', '--pids-limit=512',
        '--memory=4g', '--cpus=2', '--user', f'{uid}:{gid}', '--tmpfs', tmpfs,
        '--mount', f'type=bind,src={source},dst=/src,readonly', '--mount',
        f'type=bind,src={output},dst=/out', '-e', 'HOME=/tmp', '-e', 'LC_ALL=C',
        '-e', f'CC={compiler}', '-e', f'CFLAGS={flags}', '-e',
        f'CXXFLAGS={flags}', '--entrypoint', '/bin/sh', image, '-eu', '-c',
        '\n'.join(script)
    ]


def build(spec, recipe, repo, output, images):
    validate_spec(spec, recipe)
    if set(images) != set(spec['toolchains']):
        raise BuildError(
            'one local compiler image is required for every toolchain')
    affected, fixed = revisions(repo, spec['fix_commit'],
                                spec.get('affected_commit'))
    resolved_images = {name: image_id(ref) for name, ref in images.items()}
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise BuildError('output must be an empty directory')
    patch = run([
        'git', '-C', repo, 'diff', '--no-ext-diff', '--no-textconv', affected,
        fixed, '--'
    ])
    if not patch or len(patch) > 8 << 20:
        raise BuildError('fix diff is empty or exceeds size limit')
    (output / 'fix.diff').write_bytes(patch)
    manifest = {
        'schema_version': 2,
        'cve': spec['cve'],
        'recipe': recipe['name'],
        'repository': recipe['repository'],
        'affected_commit': affected,
        'fix_commit': fixed,
        'fix_diff_sha256': sha256_file(output / 'fix.diff'),
        'spec': spec,
        'recipe_definition': recipe,
        'variants': [],
        'failed': []
    }
    with tempfile.TemporaryDirectory(prefix='vi-source-',
                                     dir=output.parent) as tmp:
        root = Path(tmp)
        for state, commit in [('affected', affected), ('fixed', fixed)]:
            source = root / state
            export(repo, commit, source)
            for compiler, opt, pos in itertools.product(spec['toolchains'],
                                                        spec['optimizations'],
                                                        spec['positions']):
                ident = f'{state}-{compiler}-{opt[1:]}-{pos}'
                destination = output / ident
                destination.mkdir()
                flags = f'{opt} -g {POSITIONS[pos]}'
                row = {
                    'id': ident,
                    'state': state,
                    'commit': commit,
                    'toolchain': compiler,
                    'optimize': opt,
                    'position': pos,
                    'flags': flags,
                    'image_id': resolved_images[compiler],
                    'archives': []
                }
                try:
                    args = container_args(resolved_images[compiler], source,
                                          destination, TOOLCHAINS[compiler],
                                          flags, recipe['build'],
                                          recipe['archives'], pos,
                                          recipe.get('link_flags', []))

                    def reset_output():
                        # A successful retry must not inherit stale archives,
                        # metadata or the linked executable of a failed run.
                        shutil.rmtree(destination)
                        destination.mkdir()

                    result = run_with_retry(args,
                                            timeout=1800,
                                            reset=reset_output)
                    write_log(destination / 'build.log', result)
                    row['compiler_banner'] = read_small(destination /
                                                        'compiler.txt')
                    row['compiler_version'] = read_small(destination /
                                                         'version.txt')
                    row['compiler_target'] = read_small(destination /
                                                        'target.txt')
                    row['compiler_sha256'] = read_small(
                        destination / 'compiler.sha256').split()[0]
                    validate_compiler(row)
                    for i, name in enumerate(recipe['archives']):
                        file = destination / f'archive-{i}.a'
                        if file.is_symlink() or not file.is_file():
                            raise BuildError(f'missing archive {name}')
                        with file.open('rb') as stream:
                            if stream.read(8) != b'!<arch>\n':
                                raise BuildError(
                                    f'not a regular ar archive: {name}')
                        row['archives'].append({
                            'path': file.relative_to(output).as_posix(),
                            'name': name,
                            'sha256': sha256_file(file)
                        })
                    host = destination / 'host'
                    if host.is_symlink() or not host.is_file():
                        raise BuildError('missing statically linked host')
                    check_host(host, pos)
                    row['host'] = {
                        'path': host.relative_to(output).as_posix(),
                        'sha256': sha256_file(host)
                    }
                    manifest['variants'].append(row)
                except (BuildError, OSError, ValueError, IndexError,
                        subprocess.SubprocessError) as exc:
                    error = str(exc)
                    if isinstance(exc,
                                  subprocess.CalledProcessError) and exc.stderr:
                        error += '\n' + exc.stderr.decode(
                            errors='replace')[-8192:]
                    manifest['failed'].append({'id': ident, 'error': error})
                write_json(output / 'manifest.json', manifest)
    return manifest


def write_log(path, data):
    """Create *path* anew: the build may have left a link to a host file."""
    path.unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o644), 'wb') as stream:
        stream.write(data)


def read_small(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise BuildError(f'missing or unsafe build metadata: {path.name}')
    text = path.read_text().strip()
    if not text:
        raise BuildError(f'empty build metadata: {path.name}')
    return text


def validate_compiler(row):
    family, major = row['toolchain'].split('-')
    if (not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', row['compiler_version']) or
            row['compiler_version'].split('.')[0] != major or
            not row['compiler_target'].startswith('x86_64-') or
            'linux' not in row['compiler_target'] or
            not re.fullmatch(r'[0-9a-f]{64}', row['compiler_sha256']) or
        (family == 'clang') != ('clang' in row['compiler_banner'].lower())):
        raise BuildError(
            f"compiler identity differs from lane {row['toolchain']}")


def pinned_file(root, name, digest):
    relative = relative_path(name)
    path = root.joinpath(*relative.parts)
    if (not path.is_file() or
            not path.resolve().is_relative_to(root.resolve()) or
            any(p.is_symlink()
                for p in (path, *path.parents)
                if p != root.parent) or not isinstance(digest, str) or
            not re.fullmatch(r'[0-9a-f]{64}', digest) or
            sha256_file(path) != digest):
        raise BuildError(f'missing, unsafe or modified artifact: {name}')
    return path


def validate_manifest(path, cve):
    """Reject partial matrices, mislabeled lanes and modified discovery input."""
    manifest = json.loads(path.read_text())
    if (not isinstance(manifest, dict) or manifest.get('schema_version') != 2 or
            manifest.get('cve') != cve or manifest.get('failed') != []):
        raise BuildError('invalid, failed or mismatched source-build manifest')
    spec, recipe = manifest['spec'], manifest['recipe_definition']
    validate_spec(spec, recipe)
    if (spec['cve'] != cve or manifest['recipe'] != spec['recipe'] or
            manifest['repository'] != recipe['repository'] or
            manifest['fix_commit'] != spec['fix_commit'] or
            not _SHA.fullmatch(manifest['affected_commit']) or
            manifest['affected_commit'] == manifest['fix_commit'] or
        ('affected_commit' in spec and
         spec['affected_commit'] != manifest['affected_commit'])):
        raise BuildError('source-build manifest identity mismatch')
    root = path.resolve().parent
    patch = pinned_file(root, 'fix.diff', manifest['fix_diff_sha256'])
    if not 0 < patch.stat().st_size <= 8 << 20:
        raise BuildError('invalid fix diff size')
    expected = {(state, compiler, opt, pos)
                for state, compiler, opt, pos in itertools.product((
                    'affected', 'fixed'
                ), spec['toolchains'], spec['optimizations'], spec['positions'])
               }
    seen, pairs = set(), {}
    for row in manifest['variants']:
        state, compiler, opt, pos = key = tuple(
            row[k] for k in ('state', 'toolchain', 'optimize', 'position'))
        ident = f'{state}-{compiler}-{opt[1:]}-{pos}'
        if (key not in expected or key in seen or row['id'] != ident or
                row['commit'] != manifest['affected_commit' if state ==
                                          'affected' else 'fix_commit'] or
                row['flags'] != f'{opt} -g {POSITIONS[pos]}' or
                not _DIGEST.fullmatch(row['image_id'])):
            raise BuildError(f'invalid or duplicate build variant: {ident}')
        validate_compiler(row)
        fingerprint = tuple(row[k]
                            for k in ('image_id', 'compiler_version',
                                      'compiler_banner', 'compiler_target',
                                      'compiler_sha256'))
        lane = (compiler, opt, pos)
        if pairs.setdefault(lane, fingerprint) != fingerprint:
            raise BuildError(
                f'compiler drift between affected and fixed: {ident}')
        if [a['name'] for a in row['archives']] != recipe['archives']:
            raise BuildError(f'incomplete archive list: {ident}')
        for i, archive in enumerate(row['archives']):
            if archive['path'] != f'{ident}/archive-{i}.a':
                raise BuildError(f'unexpected archive path: {ident}')
            artifact = pinned_file(root, archive['path'], archive['sha256'])
            with artifact.open('rb') as stream:
                if stream.read(8) != b'!<arch>\n':
                    raise BuildError(
                        f'not a regular static archive: {artifact.name}')
        host = row['host']
        if host['path'] != f'{ident}/host':
            raise BuildError(f'unexpected linked host path: {ident}')
        check_host(pinned_file(root, host['path'], host['sha256']), pos)
        seen.add(key)
    if seen != expected:
        raise BuildError('source-build matrix is incomplete')
    return manifest, patch.read_text(encoding='utf-8', errors='strict')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', required=True, type=Path)
    parser.add_argument('--cache', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--repository',
                        type=Path,
                        help='local upstream Git clone; no network needed')
    parser.add_argument('--image',
                        action='append',
                        required=True,
                        metavar='TOOLCHAIN=IMAGE')
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.spec.read_text())
        if not isinstance(spec, dict):
            raise BuildError('spec must be a JSON object')
        name = spec.get('recipe', '')
        if not isinstance(
                name, str) or not _SAFE_NAME.fullmatch(name) or name in ('.',
                                                                         '..'):
            raise BuildError('invalid recipe name')
        recipe = json.loads((RECIPES / (name + '.json')).read_text())
        validate_spec(spec, recipe)
        images = dict(item.split('=', 1) for item in args.image)
        if len(images) != len(args.image):
            raise BuildError('duplicate image mapping')
        repo = args.repository
        if repo is None:
            args.cache.mkdir(parents=True, exist_ok=True)
            repo = args.cache / (
                'git-' + recipe['repository'].replace('/', '--') + '.git')
            url = 'https://github.com/' + recipe['repository'] + '.git'
            if not repo.exists():
                run(['git', 'clone', '--mirror', url, repo])
            else:
                origin = run(['git', '-C', repo, 'remote', 'get-url',
                              'origin']).decode().strip()
                if origin != url:
                    raise BuildError('cached upstream origin mismatch')
                run(['git', '-C', repo, 'fetch', '--prune', 'origin'])
        manifest = build(spec, recipe, repo.resolve(), args.output, images)
        print(
            f"{len(manifest['variants'])} completed; {len(manifest['failed'])} failed"
        )
        return 2 if manifest['failed'] else 0
    except (BuildError, OSError, ValueError, TypeError, KeyError,
            subprocess.SubprocessError) as exc:
        print(f'source build failed: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
