from setuptools import setup

from setuptools import setup

setup(name='pem to json dumper',
      version='1.0',
      scripts=['pem2json.py'],
      install_requires=['argparse', 'pyjq', 'argparse', 'pem'],
      python_requires='>=3.6')
