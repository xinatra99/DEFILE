"""defile — automated IoT firmware binary analysis core.

The Python core analyzes ELF binaries and extracted filesystems, produces static
investigation leads and exports structured evidence. The authenticated Go service
orchestrates jobs and the browser workbench; optional Moria handles extraction.
See README and CAPABILITIES.md for implemented scope and verification limits.
"""

__version__ = "2.8.0+defile.3"
