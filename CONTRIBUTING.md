# Contributing

Thanks for helping improve leakfinder.

1. Fork the repo and create a branch.
2. `pip install -e ".[dev]"`
3. Make your change and add tests. Test fixtures must use obviously fake secrets, never real ones.
4. Run `pytest` and make sure it passes.
5. Open a pull request describing the change.

Keep the tool dependency-free (standard library only) and compatible with Python 3.9+.
Report security issues privately through GitHub security advisories rather than public issues.