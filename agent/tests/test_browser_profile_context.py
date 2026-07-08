from pathlib import Path
from amaterasu.agent import browser as B


def test_profile_dir_default_is_backcompat():
    assert B._profile_dir(Path("/t/apex")) == Path("/t/apex/chrome-profile")


def test_profile_dir_per_context_is_isolated():
    a = B._profile_dir(Path("/t/apex"), context="userA")
    b = B._profile_dir(Path("/t/apex"), context="userB")
    assert a != b
    assert a == Path("/t/apex/chrome-profile/userA")


def test_launch_argv_threads_context_profile():
    argv = B.launch_argv("apex.test", Path("/t/apex"), ["apex.test"],
                         headless=True, context="userA")
    joined = " ".join(argv)
    assert "--userDataDir=/t/apex/chrome-profile/userA" in joined
