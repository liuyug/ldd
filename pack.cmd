
del dist\ldd.exe /q

pyinstaller ^
--onefile ^
--noconfirm ^
--console ^
ldd.py

copy dist\ldd.exe %HOMEPATH%\Scripts
