from setuptools import setup

setup(
    name="demo-r12",
    install_requires=[
        "tlslite==0.4.9",  # attendu: R12/ERROR
        "pycryptodome==3.9.0",  # attendu: R12/WARNING
        "requests",
    ],
)
