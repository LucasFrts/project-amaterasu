from amaterasu.agent.orchestrator import _build_parser


def test_parser_has_recon_strategist_flag_off_by_default():
    args = _build_parser().parse_args(["t.com", "--scope", "x"])
    assert args.recon_strategist is False


def test_parser_recon_strategist_flag_enables():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--recon-strategist"])
    assert args.recon_strategist is True
