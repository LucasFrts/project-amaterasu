.PHONY: eval eval-test
eval:
	cd .. && python3 -m amaterasu.eval.run_eval juice-shop --sha $$(git -C amaterasu rev-parse --short HEAD)

eval-test:
	python3 -m pytest eval/tests -v
