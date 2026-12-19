"""Run with ``python -m evocode_gui`` or ``evocode-gui``."""


def main():
    try:
        from .app import main as run
    except ImportError as e:
        raise SystemExit("Tkinter is required (on Debian/Ubuntu: sudo apt install python3-tk): %s" % e)
    run()


if __name__ == "__main__":
    main()
