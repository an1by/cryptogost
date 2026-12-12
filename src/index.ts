import { GostCrypto } from './gostCrypto';
import { gostEngine } from './gostEngine';
import { GostSecurity } from './gostSecurity';
import { GostCoding } from './gostCoding';
import { GostASN1 } from './gostASN1';
import { GostCMS } from './gostCMS';
import { GostCert } from './gostCert';
import { GostKeys } from './gostKeys';

const gostCrypto = new GostCrypto();

gostCrypto.security = new GostSecurity();
gostCrypto.coding = new GostCoding();
gostCrypto.asn1 = new GostASN1();
gostCrypto.cms = new GostCMS();
gostCrypto.cert = new GostCert();
gostCrypto.keys = new GostKeys();

// Maintain side-effect compatibility if running in a browser/global environment
if (typeof self !== 'undefined') {
    (self as any).gostCrypto = gostCrypto;
} else if (typeof global !== 'undefined') {
    (global as any).gostCrypto = gostCrypto;
}

export {
    gostCrypto,
    gostEngine,
    GostCrypto,
    GostSecurity,
    GostCoding,
    GostASN1,
    GostCMS,
    GostCert,
    GostKeys
};
