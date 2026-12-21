APP_ID = "io.github.pdfsigner.PdfSigner"
APP_NAME = "PDF Signer"
VERSION = "1.0.0"

import warnings as _warnings

# pyHanko imports cryptography's DSA module, which newer cryptography releases
# deprecate with a warning printed on every start. DSA isn't used here.
_warnings.filterwarnings("ignore", message=r"DSA is deprecated", module=r"pyhanko(\.|$)")
