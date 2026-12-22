# StayChain – Blockchain-Based Hotel Reservation and Trust Management

StayChain is an academic web application that combines hotel reservation workflows with a locally maintained, cryptographically verifiable transaction ledger. It is built with Python, Gradio and SQLite.

## Features

- Customer, hotel-owner and administrator dashboards
- Customer and hotel-owner registration and login
- Hotel submission and administrator approval
- Room inventory and availability search by city, dates, guest capacity, price and hotel rating
- Reservation validation, simulated wallet payment and unique booking references
- QR-code booking confirmation and booking verification
- SHA-256 payload and block hashing, linked blocks, a small proof-of-work condition and Ed25519 signatures
- Cancellation previews and refund calculation
- Hotel check-in and checkout, simulated payment settlement and StayPoints rewards
- Reward redemption with voucher codes
- Reviews restricted to customers with completed stays
- Blockchain explorer, chain validation and controlled tamper-detection/restoration demonstration

## Technology

- Python 3.10 or newer
- Gradio (web interface)
- SQLite (local database)
- Pandas (tables)
- SHA-256 (`hashlib`) and Ed25519 (`cryptography`)
- `qrcode` and Pillow (booking QR codes)
- OpenCV (optional QR-image decoding)

## Run locally (Windows)

1. Install Python 3.10+ from https://www.python.org/downloads/ . During installation, enable **Add Python to PATH**.
2. Download this repository from GitHub using **Code → Download ZIP**, then extract it.
3. Open the extracted `StayChain` folder.
4. Click the folder address bar in File Explorer, type `cmd`, and press Enter.
5. Create and activate a virtual environment:

   ```bat
   py -m venv .venv
   .venv\Scripts\activate
   ```

6. Install dependencies:

   ```bat
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

7. Start the application:

   ```bat
   python app.py --no-share
   ```

8. Open the local address printed in the terminal (normally http://127.0.0.1:7860).

To allow a temporary public Gradio share URL, run `python app.py` instead. Do not use public sharing with real personal information or real payments.

## Run on macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py --no-share
```

## Run the self-test

Before starting the interface, you can run the built-in isolated end-to-end test:

```bash
python app.py --self-test
```

The test uses a temporary SQLite database and removes it afterwards. It does not overwrite the normal application database. The source version used to prepare this repository completed **53 checks with 0 failures** in the available environment. Run the command on your own machine to verify your installed environment too.

## Demo administrator account

- Email: `admin@staychain.com`
- Password: `Admin@123`

This is a demonstration credential embedded in the academic prototype. Change it before any deployment accessible to other people. Use synthetic accounts and data only.

New customers receive a simulated welcome wallet balance of ₹50,000. Wallet balances, booking payments and hotel settlements are application demonstrations; this project does not process real money.

## Database

On first launch, StayChain creates a local SQLite database named `staychain.db` in the working directory (or at the path specified by `STAYCHAIN_DB`). The database is generated automatically and is intentionally excluded from Git by `.gitignore`. Each developer or evaluator creates their own local demo database.

## Important project scope

The blockchain component is a **single-application local ledger stored in SQLite**. It demonstrates linked hashes, a small proof-of-work condition and Ed25519 signatures. It is not a distributed public blockchain, does not use Ethereum, and does not deploy Solidity smart contracts. Reservation and refund rules are implemented as Python functions. Wallet funds are simulated.

## Repository structure

```text
StayChain/
├── app.py             # Main Gradio application and backend logic
├── requirements.txt   # Python dependencies
├── README.md          # Project overview and setup instructions
├── .gitignore         # Excludes databases, environments and local files
└── .env.example       # Example database-path setting
```

## Troubleshooting

- If `python` is not recognized on Windows, try `py` in place of `python`.
- If installation fails, upgrade pip and retry: `python -m pip install --upgrade pip`.
- If the port is already in use, close the other application using it or use Gradio's available launch configuration.
- If QR image decoding is unavailable, confirm that `opencv-python-headless` installed successfully. QR generation itself uses `qrcode` and Pillow.
- Do not upload `staychain.db`, virtual-environment folders, passwords, or real customer data to GitHub.
