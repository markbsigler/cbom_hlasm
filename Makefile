.PHONY: generate test sample clean

generate:
	antlr4 -Dlanguage=Python3 -visitor -o src/cbom_hlasm/generated grammar/HLASMCrypto.g4
	mv src/cbom_hlasm/generated/grammar/* src/cbom_hlasm/generated/
	rmdir src/cbom_hlasm/generated/grammar

test:
	pytest -v

sample:
	cbom-hlasm samples/paycrypt.hlasm --app-name PAYROLL-CRYPTO --app-version 2.4.0

clean:
	rm -rf build dist *.egg-info .pytest_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
