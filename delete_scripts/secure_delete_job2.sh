#!/bin/bash
echo 'SecureVault — Deleting original files after secure backup...'
if [ -f "heidi/download (3).jpg" ]; then
    rm -f "heidi/download (3).jpg"
    echo "Deleted: heidi/download (3).jpg"
else
    echo "Already gone: heidi/download (3).jpg"
fi
if [ -f "heidi/download.jpg" ]; then
    rm -f "heidi/download.jpg"
    echo "Deleted: heidi/download.jpg"
else
    echo "Already gone: heidi/download.jpg"
fi
echo
echo 'Done! All original files have been removed from this device.'