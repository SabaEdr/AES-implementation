# AES-128 Step-by-step Visualizer

This project is a small educational tool designed to help understand how the AES-128 encryption algorithm works internally.  
It provides a graphical interface that visualizes the encryption process step by step, including both the key schedule and the encryption rounds.
The goal of this project is not performance or production use, but to make the internal operations of AES clear and easy to follow for learning purposes.

---

## Features

- Step-by-step visualization of AES-128 encryption
- Detailed display of all encryption rounds (Round 0 to Round 10)
- Visualization of the key schedule process:
  - Initial key words
  - RotWord, SubWord, Rcon operations
  - Generation of round keys
- Separate display for:
  - State matrix (4×4)
  - Round key or key schedule words
- Highlighting of changes between consecutive steps
- Simple and lightweight GUI built with Tkinter

---

## Requirements

- Python 3.9 or newer
- Tkinter (included by default with most Python installations)

No external cryptography libraries are used.

---
## Default Test Vector
The program is pre-filled with a standard AES test vector:

Plaintext:
3243f6a8885a308d313198a2e0370734

Key:
2b7e151628aed2a6abf7158809cf4f3c

Expected Ciphertext:
3925841d02dc09fbdc118597196a0b32

This allows easy verification of the correctness of the implementation.

---
## How to Run

Clone the repository and run the Python file:

```bash
python aes_visualizer.py





