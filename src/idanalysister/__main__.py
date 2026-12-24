"""Run the same console entry point from a source checkout or a wheel."""

from idanalysister.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
