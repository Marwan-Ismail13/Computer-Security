"""Entry point for the endpoint-only SecureVoice desktop client."""
import multiprocessing
import sys

from securevoice.gui import App


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    App("endpoint").mainloop()
