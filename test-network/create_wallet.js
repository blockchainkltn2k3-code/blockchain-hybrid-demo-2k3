const { Wallets } = require('fabric-network');
const path = require('path');
const fs = require('fs');

async function main() {
  const walletPath = path.join(__dirname, 'wallet');
  const wallet = await Wallets.newFileSystemWallet(walletPath);

  if (await wallet.get('admin')) {
    console.log('Wallet already exists.');
    return;
  }

  const certPath = path.join(__dirname, 'organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp/signcerts/Admin@org1.example.com-cert.pem');
  const keyPath = path.join(__dirname, 'organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp/keystore/7b0437566180f2d9162bcebc97214ee24089f7f464ada70429d3b352e586e741_sk');  // Thay priv_sk bằng tên file key thực (ls keystore để xem)

  const cert = fs.readFileSync(certPath).toString();
  const key = fs.readFileSync(keyPath).toString();

  await wallet.put('admin', {
    credentials: {
      certificate: cert,
      privateKey: key
    },
    type: 'X.509'
  });
  console.log('Wallet created with admin identity.');
}

main().catch(console.error);
