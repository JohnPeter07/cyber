# Git Installation Guide for Windows

## Option 1: Download and Install Git for Windows (Recommended)

1. **Download Git for Windows:**
   - Go to: https://git-scm.com/download/win
   - Download the latest version (64-bit recommended)
   - Run the installer as Administrator

2. **Installation Settings:**
   - Use default settings for most options
   - Choose "Git from the command line and also from 3rd-party software"
   - Choose "Use the OpenSSL library"
   - Choose "Checkout Windows-style, commit Unix-style line endings"
   - Choose "Use Windows' default console window"

3. **Verify Installation:**
   ```bash
   git --version
   ```

## Option 2: Using Windows Package Manager (winget)

If you have winget installed:
```powershell
winget install --id Git.Git -e --source winget
```

## Option 3: Using Chocolatey

If you have Chocolatey installed:
```powershell
choco install git
```

## After Installation

1. **Configure Git:**
   ```bash
   git config --global user.name "Your Name"
   git config --global user.email "your.email@example.com"
   ```

2. **Initialize the Cybersecurity Project Repository:**
   ```bash
   cd cyber-defense-system
   git init
   git add .
   git commit -m "Initial commit: Autonomous Multi-Agent Cybersecurity Defense System"
   ```

3. **Create a GitHub Repository (Optional):**
   - Go to GitHub.com and create a new repository
   - Follow the instructions to push your local repository

## Git Commands for Your Project

```bash
# Initialize repository
git init

# Add all files
git add .

# Commit changes
git commit -m "Your commit message"

# Check status
git status

# View commit history
git log --oneline

# Create a new branch
git checkout -b feature-branch

# Push to remote repository (after setting up GitHub)
git remote add origin https://github.com/yourusername/cyber-defense-system.git
git push -u origin main
```

## Project Repository Structure

Once Git is installed, your project will be ready for version control with this structure:

```
cyber-defense-system/
├── .git/                     # Git repository data
├── .gitignore               # Git ignore file
├── README.md                # Project overview
├── PROJECT_DOCUMENTATION.md # Complete documentation
├── requirements.txt         # Python dependencies
├── agents/                  # Multi-agent system
├── api/                     # FastAPI backend
├── utils/                   # Utility modules
├── data/                    # Sample data and logs
└── tests/                   # Test scripts
```

This will make your project:
- ✅ Version controlled and trackable
- ✅ Ready for collaboration
- ✅ Suitable for academic submission
- ✅ Professional and industry-standard