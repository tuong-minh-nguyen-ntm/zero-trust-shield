# Run on Windows (PowerShell) to build Zero-Trust-Shield.exe
$ErrorActionPreference = "Stop"
python -m pip install --upgrade pip pyinstaller fastapi uvicorn python-multipart pypdf python-docx openpyxl python-pptx
pyinstaller --onefile --noconsole --name "Zero-Trust-Shield" `
  --add-data "daemon;daemon" `
  --add-data "rules;rules" `
  --collect-submodules uvicorn `
  --collect-submodules fastapi `
  --hidden-import multipart `
  windows_entry.py
Write-Host "Built: dist\Zero-Trust-Shield.exe"
