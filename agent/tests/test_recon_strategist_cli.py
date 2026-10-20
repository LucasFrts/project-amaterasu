from amaterasu.agent.orchestrator import _build_parser


def test_parser_has_recon_strategist_flag_on_by_default():
    # Shipped default is ON (orchestrator --recon-strategist default=True, help
    # "ON by default"); disable with --no-recon-strategist. Stale pre-existing
    # test asserted False — corrected to match the shipped default.
    args = _build_parser().parse_args(["t.com", "--scope", "x"])
    assert args.recon_strategist is True


def test_parser_recon_strategist_disables_with_no_flag():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--no-recon-strategist"])
    assert args.recon_strategist is False


def test_parser_recon_strategist_flag_enables():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--recon-strategist"])
    assert args.recon_strategist is True
