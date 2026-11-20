"""Package controller deployment resources alongside the Python entry point."""

import shutil
from pathlib import Path

from setuptools import setup  # pyright: ignore[reportMissingModuleSource]
from setuptools.command.build_py import build_py  # pyright: ignore[reportMissingModuleSource]


def remove_readonly_file(remove, path, error):
    if not isinstance(error, PermissionError) or Path(path).is_symlink():
        raise error
    Path(path).chmod(0o700)
    remove(path)


class Build(build_py):
    def run(self):
        build_root = Path(self.build_lib).resolve()
        package = build_root / "vps_ops"
        if package.is_symlink():
            raise ValueError("Build package directory must not be a symbolic link")
        if package.exists() and package.resolve().parent == build_root:
            shutil.rmtree(package, onexc=remove_readonly_file)
        super().run()
        target = package / "assets"
        target.mkdir(parents=True, exist_ok=True)
        for folder in ("ansible", "system"):
            shutil.copytree(
                folder,
                target / folder,
                dirs_exist_ok=True,
                copy_function=shutil.copyfile,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.o"),
            )
        shutil.copyfile("artifacts.lock.yaml", target / "artifacts.lock.yaml")


setup(cmdclass={"build_py": Build})
