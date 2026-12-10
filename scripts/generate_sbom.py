#!/usr/bin/env python3
"""Generate the reviewed source and direct runtime dependency inventory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BOM = ROOT / 'sbom.cdx.json'
# Review imports and runtime requirements before updating these hashes.
REVIEWED = {'.gitattributes': 'dcc4e04a9952ff446b9d78c624d80379b0f20f5817a89b9b2b1ab8b55b82fd52', '.gitignore': '1d5189269aa96147468b2ea7a88e45383c0fbdb5b621ca0cb6495a0bfcefe89b', 'README.md': 'b92887b32f4b2f2ab5cec73eeb8c2b0bb127512368858c56b5c82c78b3613103', 'abba.png': 'd2db807a443de7b42f2c5732d8e77393c24f4a3a2f50bd712f9f59cdf6b0b84c', 'abba_face_detected.jpg': '33f209d8b5e62a87715db61c5c0f2debf1097a6f2daf9bf75e33bfd54a5959c6', 'face_detect.py': '825ff985ce3e57c234ee3305d6c56322b879856391e8aa653d8625518a136e7d', 'face_detect_cv3.py': '04cd91a00b88f7f8bf5e7c37d95481c363a358cc2ed9e57e3ed3f89697d688b7', 'haarcascade_frontalface_default.xml': '0f7d4527844eb514d4a4948e822da90fbb16a34a0bbbbc6adc6498747a5aafb0', 'little_mix_right.jpg': 'e61e16049c39a058c23cfb9298616845185b11b5ef35d0985231f7c9574363ee', 'little_mix_wrong.jpg': '2dac0a32146cad2e77f4bf901a95601090657044cdb14b1ba66c0fe1e357c447', 'the_saturdays_right.jpg': 'e61e16049c39a058c23cfb9298616845185b11b5ef35d0985231f7c9574363ee', 'the_saturdays_wrong.jpg': '2dac0a32146cad2e77f4bf901a95601090657044cdb14b1ba66c0fe1e357c447'}
ALLOWED = set(REVIEWED) | {'SBOM.md', 'sbom.cdx.json', 'scripts/generate_sbom.py', '.github/workflows/sbom.yml'}


def generate():
    tracked = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=ROOT)
    for record in tracked.split(b'\0'):
        if not record:
            continue
        metadata, path = record.split(b'\t', 1)
        mode, _, stage = metadata.split()
        name = os.fsdecode(path)
        if mode != b'100644' or stage != b'0' or not (name.endswith('.md') or name in ALLOWED):
            raise ValueError(f'Unreviewed tracked file: {name!r}; update inventory and its scope.')
    for name, expected in REVIEWED.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f'{name} changed: review requirements, update inventory and reviewed hash.')
    root = 'repository:sodejm/FaceDetect'
    refs = ['runtime:python', 'module:cv2']
    components = [
        {'type': 'framework', 'bom-ref': refs[0], 'name': 'Python', 'description': 'Direct runtime; version is not pinned.'},
        {'type': 'library', 'bom-ref': refs[1], 'name': 'cv2 (OpenCV)', 'description': 'Direct import; OpenCV 3 is mentioned in README. Distribution and version are not pinned.'},
    ]
    files = sorted(name for name in REVIEWED if name.endswith(('.py', '.xml', '.png', '.jpg')))
    components.extend({'type': 'file', 'bom-ref': 'file:' + name, 'name': name, 'hashes': [{'alg': 'SHA-256', 'content': REVIEWED[name]}]} for name in files)
    deps = [{'ref': root, 'dependsOn': sorted(c['bom-ref'] for c in components)}]
    deps.extend({'ref': 'file:' + name, 'dependsOn': refs} for name in files if name.endswith('.py'))
    deps.extend({'ref': ref} for ref in refs)
    bom = {'$schema': 'https://cyclonedx.org/schema/bom-1.6.schema.json', 'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
           'metadata': {'component': {'type': 'application', 'bom-ref': root, 'name': 'FaceDetect', 'externalReferences': [{'type': 'vcs', 'url': 'https://github.com/sodejm/FaceDetect'}]}}, 'components': components, 'dependencies': deps}
    return (json.dumps(bom, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        expected = generate()
        if args.check:
            if not BOM.is_file() or BOM.read_bytes() != expected:
                raise ValueError('SBOM missing or stale; regenerate after reviewing dependencies.')
        else:
            BOM.write_bytes(expected)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print('SBOM current' if args.check else 'SBOM generated')
    return 0


if __name__ == '__main__':
    sys.exit(main())
