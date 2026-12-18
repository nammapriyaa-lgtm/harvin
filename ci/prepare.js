// Stamps build date + version into the app before packaging.
const fs = require('fs'); const path = require('path');
const app = path.join(__dirname, '..', 'src');
const pkgFile = path.join(app, 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8'));
if (process.env.HARVIN_VERSION) pkg.version = process.env.HARVIN_VERSION;
fs.writeFileSync(pkgFile, JSON.stringify(pkg, null, 2) + '\n');
const electron = require('electron/package.json').version;
fs.writeFileSync(path.join(app, 'build-info.json'), JSON.stringify({ buildDate: Date.now(), electron, channel: process.env.GITHUB_ACTIONS ? 'release' : 'local' }) + '\n');
console.log(`Harvin ${pkg.version} on Electron ${electron}`);
