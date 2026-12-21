# Streamlit deployment import fix

This package contains the complete CYBER IMPACT application. Its `modules/ui.py` exports both `apply_theme` and `brand_lockup`, as required by `app.py`.

For the deployment path shown in the reported traceback, keep the folder layout intact and set the Streamlit Community Cloud **Main file path** to:

`SOC_Alert_Triage_Website_Cleaned/app.py`

Commit the complete folder (not only `app.py`) so that `app.py` and `modules/ui.py` come from the same release. Then reboot the app from Streamlit Cloud.
