# 🔐 CryptoMancer -- Multi-Algorithm Encryption GUI

CryptoMancer is a desktop encryption application built using C++ and Qt6
that allows users to encrypt and decrypt files and images using multiple
cryptographic algorithms.

The goal of this project is to demonstrate the practical implementation
of classical and modern encryption techniques while building a real
GUI-based desktop application. CryptoMancer combines cryptography
concepts with secure file handling and modular software design.

This project also helped explore how encryption algorithms work
internally while integrating them into a usable graphical interface.

------------------------------------------------------------------------

# 🚀 Features

• GUI-based encryption and decryption tool\
• Support for file and image encryption\
• Multiple cryptographic algorithms implemented\
• Lightweight and fast desktop application\
• Modular encryption workflow\
• Cross-platform support through Qt framework

------------------------------------------------------------------------

# 🔑 Supported Encryption Algorithms

CryptoMancer implements both classical and modern symmetric encryption
algorithms.

  Algorithm       Type        Description
  --------------- ----------- -----------------------------------
  Caesar Cipher   Classical   Simple character shift encryption
  One Time Pad    Classical   Random key based encryption
  DES             Symmetric   56-bit encryption standard
  3DES            Symmetric   Triple DES encryption
  AES-256         Symmetric   Industry standard encryption

These algorithms are included to demonstrate the evolution of
cryptographic security techniques.

------------------------------------------------------------------------

# 🏗️ Project Structure

    CryptoMancer
    │
    ├── build/                     # Build output directory
    ├── CMakeLists.txt             # CMake build configuration
    ├── CMakeLists.txt.user        # Qt Creator user configuration
    ├── Cipher_Gui_en_IN.ts        # Qt translation file
    ├── main.cpp                   # Main application source code
    ├── stb_image.h                # Image loading library
    └── stb_image_write.h          # Image writing library

The project uses stb_image libraries for image processing and Qt6 for
the graphical user interface.

------------------------------------------------------------------------

# 🖥️ Tech Stack

Language\
• C++

Framework\
• Qt6

Build System\
• CMake

Libraries\
• stb_image\
• stb_image_write

------------------------------------------------------------------------

# 📦 Prerequisites

Before building CryptoMancer, ensure the following tools are installed:

• Qt6\
• C++ Compiler (GCC / MSVC / Clang)\
• CMake\
• Git

------------------------------------------------------------------------

# ⚙️ Installing Qt6

## Windows

1.  Download the Qt installer from\
    https://www.qt.io/download

2.  Run the Qt Online Installer

3.  During installation select:

Qt 6.x\
Desktop Development Tools\
MinGW or MSVC Compiler

4.  After installation, open Qt Creator.

------------------------------------------------------------------------

## Linux (Ubuntu / Debian)

Install Qt6 and development tools:

sudo apt update\
sudo apt install qt6-base-dev qt6-tools-dev cmake build-essential

Verify installation:

qmake6 --version

------------------------------------------------------------------------

## macOS

Install Qt and CMake using Homebrew:

brew install qt cmake

------------------------------------------------------------------------

# 📥 Clone the Repository

git clone https://github.com/Pragy2009/cryptomancer.git\
cd cryptomancer

------------------------------------------------------------------------

# 🛠️ Build the Project

## Method 1 -- Using Qt Creator (Recommended)

1.  Open Qt Creator\
2.  Click Open Project\
3.  Select CMakeLists.txt\
4.  Choose a Desktop Kit\
5.  Click Build\
6.  Run the application

------------------------------------------------------------------------

## Method 2 -- Using Terminal

mkdir build\
cd build

cmake ..

make

Run the application:

./CryptoMancer

------------------------------------------------------------------------

# 🎮 How to Use

1.  Launch the CryptoMancer application\
2.  Select the encryption algorithm\
3.  Choose the file or image to encrypt\
4.  Provide the encryption key if required\
5.  Click Encrypt\
6.  Use Decrypt to restore the original file

------------------------------------------------------------------------

# ⚠️ Security Notice

CryptoMancer is designed primarily for educational and demonstration
purposes.

Some algorithms included in the application (such as Caesar Cipher and
DES) are no longer considered secure for modern production systems. They
are implemented to demonstrate cryptographic concepts and historical
encryption methods.

AES-256 provides strong encryption but should still be used carefully in
real-world security environments.

------------------------------------------------------------------------

# 📚 What This Project Demonstrates

• Implementation of cryptographic algorithms\
• Secure file and image processing\
• GUI application development with Qt\
• Modular C++ project structure\
• Practical cryptography concepts

------------------------------------------------------------------------

# 📈 Future Improvements

• Add RSA encryption\
• Add SHA-256 hashing support\
• Password-based key derivation\
• Drag-and-drop file encryption\
• Secure key management\
• Export encrypted files securely

------------------------------------------------------------------------

# 👨‍💻 Author

Pragy Jha

GitHub\
https://github.com/Pragy2009

------------------------------------------------------------------------

⭐ If you find this project useful, consider giving it a star.
