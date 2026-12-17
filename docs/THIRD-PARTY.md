# Third-party components in the Redacted image

Redacted's own code is Apache-2.0. The live image also contains other
software, each under its own licence.

## Fox-IT Dissect (VMFS reader)

Redacted reads VMware VMFS 5 and VMFS 6 datastores with Fox-IT's Dissect
modules. In the field, the older `vmfs-tools` could not open a real VMFS 5
datastore (`FSInfo: invalid magic number`), and Dissect's author documents
many `vmfs-tools` bugs. Dissect parses the datastore in Python straight from
the locked block device, opened read-only.

| Package | Version | Licence | Source |
|---|---|---|---|
| dissect.vmfs | 3.13 | AGPL-3.0-or-later | https://github.com/fox-it/dissect.vmfs (PyPI sdist `dissect_vmfs-3.13.tar.gz`) |
| dissect.cstruct | 4.7 | Apache-2.0 | https://github.com/fox-it/dissect.cstruct |
| dissect.util | 3.24 | Apache-2.0 | https://github.com/fox-it/dissect.util |

They are bundled **unmodified**, as published on PyPI and pinned by SHA-256 in
`image/requirements-image.txt`. In the image they live in
`/usr/lib/redacted/vendor/`, with their licence files in each `*.dist-info/`
folder. The corresponding source code is at the links above, at the listed
versions.

Because dissect.vmfs is AGPL-3.0-or-later, anyone who distributes the
Redacted image must also make that component's source available under the
AGPL; pointing to the upstream release above satisfies this for an unmodified
copy. Redacted's own code stays Apache-2.0.

### Test data

CI downloads the dissect.vmfs 3.13 source package (pinned by SHA-256) and uses
its sample VMFS 5 and VMFS 6 volumes in the unit tests and the QEMU proof.
The sample data is not stored in this repository.

## Debian packages and forensic tools

The rest of the image is Debian 13 packages (including The Sleuth Kit,
libewf, hivex, vmfs-tools and vmfs6-tools). Each release lists them in
`redacted-<version>-packages.txt`.
