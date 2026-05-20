@echo off
echo SecureVault — Deleting original files after secure backup...
echo.
if exist "heidi\download (3).jpg" (
    del /F /Q "heidi\download (3).jpg"
    echo Deleted: heidi\download (3).jpg
) else (
    echo Already gone: heidi\download (3).jpg
)
if exist "heidi\download.jpg" (
    del /F /Q "heidi\download.jpg"
    echo Deleted: heidi\download.jpg
) else (
    echo Already gone: heidi\download.jpg
)
echo.
echo Done! All original files have been removed from this device.
pause