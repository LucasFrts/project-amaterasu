from amaterasu.agent.orchestrator import _build_parser


def test_parser_has_recon_strategist_flag_on_by_default():
    # recon_strategist was flipped ON by default in 8a60f2b (feat(eval):
    # recon_strategist default-on); BooleanOptionalAction default=True.
    args = _build_parser().parse_args(["t.com", "--scope", "x"])
    assert args.recon_strategist is True


def test_parser_recon_strategist_flag_can_be_disabled():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--no-recon-strategist"])
    assert args.recon_strategist is False


def test_parser_recon_strategist_flag_enables():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--recon-strategist"])
    assert args.recon_strategist is True
