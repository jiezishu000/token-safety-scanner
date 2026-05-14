# Token Safety Scanner 🔍

**Multi-chain rug pull & honeypot detector for ERC-20 / BEP-20 tokens.**

Scan any token on Ethereum, BSC, or Polygon for security red flags — ownership, mint functions, pausable, blacklist, taxes, and more. Get a clear safety score in seconds.

```bash
pip install web3 requests
python3 token_safety_scanner.py --address 0x... --chain polygon
```

## Why?

Token scams account for ~45% of rug pulls. Before buying any token, check:
- Is ownership renounced?
- Can the owner mint unlimited tokens?
- Can trading be paused?
- Is there a blacklist to block sells?
- Are there hidden taxes?

This scanner checks all of these in one command.

## Quick Start

```bash
git clone https://github.com/jiezishu000/token-safety-scanner
cd token-safety-scanner
pip install web3 requests
python3 token_safety_scanner.py -a 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359 -c polygon
```

## Supported Chains

| Chain | RPC | Native Token |
|-------|-----|-------------|
| Ethereum | `ethereum-rpc.publicnode.com` | ETH |
| BSC | `bsc-rpc.publicnode.com` | BNB |
| Polygon | `polygon-bor-rpc.publicnode.com` | MATIC |

## Example Output

```
==========================================================
  Token Safety Scan Report
  POLYGON | 0x3c499c...c3359
==========================================================

  Token:   USD Coin (USDC)
  Supply:  1,000,000,000.00
  Owner:   0x0000000000000000000000000000000000000000

  Safety:  🟢 95/100 (LOW RISK)
```

## Safety Score

| Score | Risk | Meaning |
|-------|------|---------|
| 80-100 | Low | Standard token, no major flags |
| 50-79 | Medium | Some red flags, proceed with caution |
| 25-49 | High | Multiple risk factors |
| 0-24 | Critical | Likely a scam / rug pull |

## Flags Checked

- [x] Ownership status (renounced?)
- [x] Mint function (unlimited supply?)
- [x] Pausable transfers (can they freeze you?)
- [x] Blacklist (can they block your address?)
- [x] Buy/sell tax (hidden fees?)
- [x] Max transaction/wallet limits

## Donations

If this tool saved you from a rug pull, send 1 USDT (Polygon):

```
0x1b6C028199952eE1a8079dB02acfFCCfC881f76d
```

## License

MIT
