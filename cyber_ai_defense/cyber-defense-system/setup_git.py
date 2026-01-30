#!/usr/bin/env python3
"""
Git setup script for the Cybersecurity Defense System
Run this after installing Git to initialize the repository
"""
import subprocess
import os
import sys

def run_command(command, description):
    """Run a command and handle errors"""
    print(f"🔧 {description}...")
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"✅ {description} completed")
            if result.stdout.strip():
                print(f"   Output: {result.stdout.strip()}")
            return True
        else:
            print(f"❌ {description} failed")
            print(f"   Error: {result.stderr.strip()}")
            return False
    except Exception as e:
        print(f"❌ {description} failed: {e}")
        return False

def setup_git_repository():
    """Set up Git repository for the cybersecurity project"""
    print("🚀 Setting up Git repository for Cybersecurity Defense System")
    print("=" * 70)
    
    # Check if Git is installed
    if not run_command("git --version", "Checking Git installation"):
        print("\n❌ Git is not installed or not in PATH")
        print("Please install Git first using the instructions in INSTALL_GIT.md")
        return False
    
    # Check if already a Git repository
    if os.path.exists('.git'):
        print("📁 Git repository already exists")
        run_command("git status", "Checking repository status")
        return True
    
    # Initialize Git repository
    if not run_command("git init", "Initializing Git repository"):
        return False
    
    # Configure Git (you can modify these)
    print("\n🔧 Configuring Git...")
    print("Note: You can change these later with 'git config --global user.name \"Your Name\"'")
    
    # Check if global config exists
    result = subprocess.run("git config --global user.name", shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        run_command('git config --global user.name "Cybersecurity Student"', "Setting default user name")
        run_command('git config --global user.email "student@university.edu"', "Setting default email")
        print("⚠️  Please update your Git configuration with your actual details:")
        print('   git config --global user.name "Your Actual Name"')
        print('   git config --global user.email "your.email@domain.com"')
    
    # Add all files
    if not run_command("git add .", "Adding all files to repository"):
        return False
    
    # Create initial commit
    commit_message = "Initial commit: Autonomous Multi-Agent Cybersecurity Defense System"
    if not run_command(f'git commit -m "{commit_message}"', "Creating initial commit"):
        return False
    
    # Create main branch (modern Git standard)
    run_command("git branch -M main", "Setting main branch")
    
    print("\n" + "=" * 70)
    print("🎯 GIT REPOSITORY SETUP COMPLETED SUCCESSFULLY")
    print("=" * 70)
    print("✅ Repository initialized")
    print("✅ All files added and committed")
    print("✅ Ready for version control")
    
    print("\n📚 Next Steps:")
    print("1. Create a GitHub repository at https://github.com/new")
    print("2. Connect your local repository:")
    print("   git remote add origin https://github.com/yourusername/cyber-defense-system.git")
    print("   git push -u origin main")
    print("\n🔧 Useful Git Commands:")
    print("   git status          - Check repository status")
    print("   git add .           - Add all changes")
    print("   git commit -m \"msg\" - Commit changes")
    print("   git log --oneline   - View commit history")
    print("   git push            - Push to remote repository")
    
    return True

def show_project_info():
    """Show project information"""
    print("\n📊 Project Information:")
    print("=" * 40)
    print("Project: Autonomous Multi-Agent Cybersecurity Defense System")
    print("Type: Final Year Project / Academic Research")
    print("Architecture: Multi-Agent AI System")
    print("Technology: Python, FastAPI, Machine Learning")
    print("Safety: Simulation-based, Human-in-the-loop")
    print("Status: Production-ready for academic evaluation")
    
    # Count files
    file_count = 0
    for root, dirs, files in os.walk('.'):
        if '.git' not in root:
            file_count += len(files)
    
    print(f"Files: {file_count} files in repository")
    print("Documentation: Complete with README and technical docs")
    print("Testing: Comprehensive test suite included")
    print("API: RESTful API with interactive documentation")

if __name__ == "__main__":
    print("🔐 Cybersecurity Defense System - Git Setup")
    
    # Change to project directory if not already there
    if not os.path.exists('agents') or not os.path.exists('api'):
        print("❌ Please run this script from the cyber-defense-system directory")
        sys.exit(1)
    
    success = setup_git_repository()
    
    if success:
        show_project_info()
        print("\n🎓 Repository ready for academic submission!")
        print("📝 Perfect for Final Year Project evaluation")
    else:
        print("\n❌ Git setup encountered issues")
        print("Please check the error messages above and try again")