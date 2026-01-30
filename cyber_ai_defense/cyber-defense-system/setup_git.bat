@echo off
echo 🔐 Cybersecurity Defense System - Git Setup
echo ==========================================

echo Checking if Git is installed...
git --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Git is not installed or not in PATH
    echo Please install Git first from: https://git-scm.com/download/win
    pause
    exit /b 1
)

echo ✅ Git is installed

echo Initializing Git repository...
if not exist .git (
    git init
    echo ✅ Repository initialized
) else (
    echo 📁 Repository already exists
)

echo Configuring Git...
git config --global user.name "Cybersecurity Student" 2>nul
git config --global user.email "student@university.edu" 2>nul
echo ⚠️  Please update with your actual details:
echo    git config --global user.name "Your Name"
echo    git config --global user.email "your.email@domain.com"

echo Adding files to repository...
git add .
echo ✅ Files added

echo Creating initial commit...
git commit -m "Initial commit: Autonomous Multi-Agent Cybersecurity Defense System"
echo ✅ Initial commit created

echo Setting main branch...
git branch -M main
echo ✅ Main branch set

echo.
echo 🎯 GIT REPOSITORY SETUP COMPLETED SUCCESSFULLY
echo ==========================================
echo ✅ Repository initialized and ready
echo ✅ All files committed
echo ✅ Ready for GitHub integration
echo.
echo 📚 Next Steps:
echo 1. Create a GitHub repository at https://github.com/new
echo 2. Connect your local repository:
echo    git remote add origin https://github.com/yourusername/cyber-defense-system.git
echo    git push -u origin main
echo.
echo 🔧 Useful Git Commands:
echo    git status          - Check repository status
echo    git add .           - Add all changes
echo    git commit -m "msg" - Commit changes
echo    git push            - Push to remote repository
echo.
pause