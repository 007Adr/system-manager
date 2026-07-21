from setuptools import setup, find_packages

setup(
    name='system-manager',
    version='2.0.0',
    description='Plateforme de monitoring reseau et systeme (Windows/Linux) — God Mode',
    packages=find_packages(exclude=('tests', 'tests.*')),
    include_package_data=True,
    package_data={
        'ui': ['styles/*.qss'],
        'resources': ['icons/*', 'images/*', 'data/*', 'translations/*'],
    },
    install_requires=[
        'PySide6>=6.5,<7',
        'pyqtgraph>=0.13.5',
        'qtawesome>=1.3.0',
        'psutil>=5.9.5',
        'pydantic>=2.0,<3',
    ],
    extras_require={
        'dev': ['pytest>=7.2', 'pyinstaller>=6.6', 'pillow>=10.0'],
    },
    entry_points={
        'gui_scripts': [
            'system-manager=main:main',
        ],
    },
    python_requires='>=3.9',
)
