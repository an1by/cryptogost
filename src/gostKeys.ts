/** 
 * @file Key and Certificate Store methods
 * @version 1.76
 * @copyright 2014-2016, Rudolf Nickolaev. All rights reserved.
 */

/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *    
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 * 
 */

import { GostASN1 } from './gostASN1';
import { GostCert } from './gostCert';
import { GostCMS } from './gostCMS';
import { GostSecurity } from './gostSecurity';
import { GostCoding } from './gostCoding';

const asn1 = new GostASN1();
const cert = new GostCert();
const cms = new GostCMS();
const security = new GostSecurity();
const coding = new GostCoding();
const providers = security.providers;

const root: any = typeof self !== 'undefined' ? self : (typeof global !== 'undefined' ? global : window);

// Expand javascript object
function expand(...args: any[]): any {
    var r: any = {};
    for (var i = 0, n = args.length; i < n; i++) {
        var item = args[i];
        if (typeof item === 'object')
            for (var name in item)
                if (item.hasOwnProperty(name))
                    r[name] = item[name];
    }
    return r;
}

// Get random values
function getSeed(length: number): ArrayBuffer {
    var seed = new Uint8Array(length);
    (global as any).gostCrypto.getRandomValues(seed);
    return seed.buffer;
}

// Get buffer
function buffer(d: any): ArrayBuffer {
    if (d instanceof ArrayBuffer)
        return d;
    else if (d && d.buffer && d.buffer instanceof ArrayBuffer)
        return d.byteOffset === 0 && d.byteLength === d.buffer.byteLength ?
                d.buffer : new Uint8Array(new Uint8Array(d, d.byteOffset, d.byteLength)).buffer;
    else
        throw new Error('CryptoOperationData required');
}

// Today date + n days with time
function now(n?: number): Date {
    var date = new Date();
    if (n)
        date.setDate(date.getDate() + n);
    return date;
}

// Today date + n days
function today(n?: number): Date {
    var date = now(n);
    date.setHours(0, 0, 0, 0);
    return date;
}

// Check the buffers to equal
function equalBuffers(r1: any, r2: any): boolean {
    var s1 = new Uint8Array(r1),
            s2 = new Uint8Array(r2);
    if (s1.length !== s2.length)
        return false;
    for (var i = 0, n = s1.length; i < n; i++)
        if (s1[i] !== s2[i])
            return false;
    return true;
}

// Generate new alias
function generateUUID(): string {
    var r = new Uint8Array(getSeed(16)), s = '';
    for (var i = 0; i < 16; i++)
        s += ('00' + r[i].toString(16)).slice(-2);
    return s.substr(0, 8) + '-' + s.substr(8, 4) + '-4' + s.substr(13, 3) +
            '-9' + s.substr(17, 3) + '-' + s.substr(20, 12);
}

// Return get32 from buffer
function get32(buffer: ArrayBuffer, offset: number): number {
    var r = new Uint8Array(buffer, offset, 4);
    return (r[3] << 24) | (r[2] << 16) | (r[1] << 8) | r[0];
}

function set32(buffer: ArrayBuffer, offset: number, int: number): Uint8Array {
    var r = new Uint8Array(buffer, offset, 4);
    r[3] = int >>> 24;
    r[2] = int >>> 16 & 0xff;
    r[1] = int >>> 8 & 0xff;
    r[0] = int & 0xff;
    return r;
}

// Salt size
function saltSize(algorithm: any): number {
    switch (algorithm.id) {
        case 'pbeWithSHAAnd40BitRC2-CBC':
        case 'pbeWithSHAAnd128BitRC2-CBC':
            return 8;
        case 'pbeUnknownGost':
            return 16;
        case 'sha1':
            return 20;
        default:
            return 32;
    }
}

// Password to bytes
function passwordData(derivation: any, password: any): ArrayBuffer {
    if (!password)
        return new ArrayBuffer(0);
    if (derivation.name.indexOf('CPKDF') >= 0) {
        // CryptoPro store password
        var r = [];
        for (var i = 0; i < password.length; i++) {
            var c = password.charCodeAt(i);
            r.push(c & 0xff);
            r.push(c >>> 8 & 0xff);
            r.push(0);
            r.push(0);
        }
        return new Uint8Array(r).buffer;
    } else if (derivation.name.indexOf('PFXKDF') >= 0)
        // PKCS#12 unicode password
        return coding.Chars.decode(password + '\0', 'unicode');
    else
        // PKCS#5 password mode
        return coding.Chars.decode(password, 'utf8');
}

export class PKCS8 extends (asn1.PrivateKeyInfo as any) {
    constructor(keyInfo?: any) {
        super(keyInfo);
    }

    async getPrivateKey(): Promise<any> {
        var keyUsages = (this.privateKeyAlgorithm.id === 'rsaEncryption') ? ['sign'] :
                ['sign', 'deriveKey', 'deriveBits'];
        const subtle: any = (global as any).gostCrypto.subtle;
        return await subtle.importKey('pkcs8', this.encode(), this.privateKeyAlgorithm, true, keyUsages);
    }

    async setPrivateKey(privateKey: any): Promise<this> {
        const subtle: any = (global as any).gostCrypto.subtle;
        const keyInfo = await subtle.exportKey('pkcs8', privateKey);
        (asn1.PrivateKeyInfo as any).call(this, keyInfo);
        return this;
    }

    async generate(req: any, keyAlgorithm: any): Promise<any> {
        if (!(req instanceof (cert.Request as any)))
            req = new (cert.Request as any)(req);
        // Generate request
        const key = await req.generate(keyAlgorithm);
        (asn1.PrivateKeyInfo as any).call(this, key);
        return req;
    }
}

export class PKCS8Encrypted extends (asn1.EncryptedPrivateKeyInfo as any) {
    constructor(encryptedKey?: any) {
        super(encryptedKey);
    }

    async getKey(keyPassword: any): Promise<PKCS8> {
        const engine = new (cms.EncryptedDataContentInfo as any)({
            contentType: 'encryptedData',
            version: 0,
            encryptedContentInfo: {
                contentType: 'data',
                contentEncryptionAlgorithm: this.encryptionAlgorithm,
                encryptedContent: this.encryptedData
            }
        });
        const contentInfo = await engine.getEnclosed(keyPassword);
        // Create key object
        return (PKCS8 as any).decode(contentInfo.content);
    }

    async getPrivateKey(keyPassword: any): Promise<any> {
        const keyInfo = await this.getKey(keyPassword);
        return await keyInfo.getPrivateKey();
    }

    async setKey(keyInfo: any, keyPassword: any, encryptionAlgorithm?: any): Promise<this> {
        keyInfo = new PKCS8(keyInfo);
        const engine = new (cms.EncryptedDataContentInfo as any)();
        await engine.encloseContent(keyInfo.encode(), keyPassword, encryptionAlgorithm || options.providerName);
        this.encryptionAlgorithm = engine.encryptedContentInfo.contentEncryptionAlgorithm;
        this.encryptedData = engine.encryptedContentInfo.encryptedContent;
        return this;
    }

    async setPrivateKey(privateKey: any, keyPassword: any, encryptionAlgorithm?: any): Promise<this> {
        const keyInfo = await new PKCS8().setPrivateKey(privateKey);
        return await this.setKey(keyInfo, keyPassword, encryptionAlgorithm);
    }

    async generate(req: any, keyPassword: any, keyAlgorithm: any, encryptionAlgorithm?: any): Promise<any> {
        if (!(req instanceof (cert.Request as any)))
            req = new (cert.Request as any)(req);
        // Generate request
        const key = await req.generate(keyAlgorithm);
        await this.setKey(key, keyPassword, encryptionAlgorithm);
        return req;
    }
}

export class SignalComKeyContainer {
    'mk.db3': any;
    'masks.db3': any;
    'kek.opq': any;
    'rand.opq': any;

    constructor(container?: any) {
        if (container) {
            var self: any = this;
            ['mk.db3', 'masks.db3', 'kek.opq', 'rand.opq'].forEach(function (name) {
                self[name] = container[name];
            });
        }
    }

    async getEncryptionKey(keyPassword: any): Promise<any> {
        var self: any = this, wrapping = providers['SC-01'].wrapping,
                encryption = providers['SC-01'].encryption,
                derivation = providers['SC-01'].derivation,
                masks = self['masks.db3'], mk = self['mk.db3'], kek = self['kek.opq'];
        
        const subtle: any = (global as any).gostCrypto.subtle;
        let decrypedMasks: any;

        if ((!masks || !mk || !kek))
            throw new Error('Not enougth key container files');
        // Check for encrypted key
        if (masks.byteLength > 32) {
            if (keyPassword) {
                // Extract password based encryption mask
                const integrityKey = await subtle.importKey('raw', coding.Chars.decode(keyPassword, 'utf8'),
                        derivation, false, ['deriveKey', 'deriveBits']);
                const encryptionKey = await subtle.deriveKey(expand(derivation,
                        { salt: new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]) }),
                        integrityKey, encryption, false, ['decrypt']);
                const encrypted = new (cms.EncryptedDataContentInfo as any)(masks);
                const digested = await encrypted.getEnclosed(encryptionKey);
                const data = await digested.verify();
                decrypedMasks = data.content;
            } else
                throw new Error('Key password is required');
        } else if (keyPassword)
            throw new Error('Key password is not required');
        else
            decrypedMasks = masks;

        // Combine masks
        masks = decrypedMasks;
        var mkm = new Uint8Array(mk.byteLength + masks.byteLength);
        mkm.set(new Uint8Array(mk), 0);
        mkm.set(new Uint8Array(masks), mk.byteLength);
        // Import master key
        const unwrappingKey = await subtle.importKey('raw', mkm.buffer, wrapping, false, ['unwrapKey']);
        // Unwrap kek
        return await subtle.unwrapKey('raw', kek, unwrappingKey, wrapping, encryption,
                false, ['wrapKey', 'unwrapKey']);
    }

    async generateContainer(keyPassword: any): Promise<any> {
        var self: any = this, wrapping = providers['SC-01'].wrapping,
                encryption = providers['SC-01'].encryption,
                derivation = providers['SC-01'].derivation,
                digest = providers['SC-01'].digest,
                encryptionKey: any, wrappingKey: any;

        const subtle: any = (global as any).gostCrypto.subtle;
        // Generate wrapping key
        const key = await subtle.generateKey(wrapping, true, ['wrapKey']);
        wrappingKey = key;
        // Split masks
        var len = wrappingKey.buffer.byteLength;
        self['mk.db3'] = new Uint8Array(new Uint8Array(wrappingKey.buffer, 0, len - 32)).buffer;
        var masks = new Uint8Array(new Uint8Array(wrappingKey.buffer, len - 32, 32)).buffer;
        if (keyPassword) {
            // Encrypt masks
            var encrypted = new (cms.EncryptedDataContentInfo as any)(),
                    digested: any = new (cms.DigestedDataContentInfo as any)();
            // Digest data
            await digested.encloseContent(masks, digest);
            digested = {// Double wrapping - SignalCom mistake
                contentType: 'digestedData',
                content: digested.encode()
            };
            const integrityKey = await subtle.importKey('raw', coding.Chars.decode(keyPassword, 'utf8'),
                    derivation, false, ['deriveKey', 'deriveBits']);
            const encKey = await subtle.deriveKey(expand(derivation,
                    { salt: new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]) }),
                    integrityKey, encryption, false, ['encrypt']);
            // Encrypt data with password
            await encrypted.encloseContent(digested, encKey, encryption);
            masks = encrypted.encode();
        }
        self['masks.db3'] = masks;
        // Generate encryption key
        encryptionKey = await subtle.generateKey(encryption, false, ['wrapKey', 'unwrapKey']);
        // Wrap encryption key
        self['kek.opq'] = await subtle.wrapKey('raw', encryptionKey, wrappingKey, wrapping);
        // Generate random seed
        const randomKey = await subtle.generateKey(encryption, false, ['wrapKey', 'unwrapKey']);
        // Wrap random seed
        self['rand.opq'] = await subtle.wrapKey('raw', randomKey, wrappingKey, wrapping);
        return encryptionKey;
    }
}

export class SignalComPrivateKeyInfo extends (asn1.GostWrappedPrivateKey as any) {
    'mk.db3': any;
    'masks.db3': any;
    'kek.opq': any;
    'rand.opq': any;

    constructor(keyInfo?: any, container?: any) {
        super(keyInfo);
        if (container) {
            var self: any = this;
            ['mk.db3', 'masks.db3', 'kek.opq', 'rand.opq'].forEach(function (name) {
                self[name] = container[name];
            });
        }
    }

    async getEncryptionKey(keyPassword: any): Promise<any> {
        return await (SignalComKeyContainer.prototype as any).getEncryptionKey.call(this, keyPassword);
    }

    async generateContainer(keyPassword: any): Promise<any> {
        return await (SignalComKeyContainer.prototype as any).generateContainer.call(this, keyPassword);
    }

    async getKey(keyPassword: any): Promise<PKCS8> {
        const privateKey = await this.getPrivateKey(keyPassword);
        return await new PKCS8().setPrivateKey(privateKey);
    }

    async getPrivateKey(keyPassword: any): Promise<any> {
        var self: any = this, wrapping = providers['SC-01'].wrapping,
                publicKeyData: any;
        
        const subtle: any = (global as any).gostCrypto.subtle;
        // Get password key
        const encryptionKey = await this.getEncryptionKey(keyPassword);
        // Unwrap private key
        const privateKey = await subtle.unwrapKey('raw', self.privateKeyWrapped, encryptionKey, wrapping,
                self.privateKeyAlgorithm, true, ['sign', 'deriveKey', 'deriveBits']);
        publicKeyData = self.attributes && self.attributes['id-sc-gostR3410-2001-publicKey'];
        // Generate key pair
        let keyPair: any;
        if (publicKeyData)
            keyPair = await subtle.generateKey(expand(privateKey.algorithm, { ukm: privateKey.buffer }),
                    privateKey.extractable, privateKey.usages);
        else
            keyPair = { privateKey: privateKey };
        
        // Compare public key
        if (publicKeyData && !equalBuffers(keyPair.publicKey.buffer, publicKeyData))
            throw new Error('Check public key failed');
        return keyPair.privateKey;
    }

    async setKey(keyInfo: any, keyPassword: any): Promise<this> {
        const privateKey = await new PKCS8(keyInfo).getPrivateKey();
        return await this.setPrivateKey(privateKey, keyPassword);
    }

    async setPrivateKey(privateKey: any, keyPassword: any): Promise<this> {
        var self: any = this, wrapping = providers['SC-01'].wrapping, wrappedData: any;
        const subtle: any = (global as any).gostCrypto.subtle;
        
        // Get or generate encryption key
        let encryptionKey: any;
        try {
            encryptionKey = await this.getEncryptionKey(keyPassword);
        } catch (e) {
            encryptionKey = await this.generateContainer(keyPassword);
        }

        // Encrypt key buffer
        wrappedData = await subtle.wrapKey('raw', privateKey, encryptionKey, wrapping);
        // Generate public key
        const keyPair = await subtle.generateKey(expand(privateKey.algorithm,
                { ukm: privateKey.buffer }), true, ['sign', 'verify']);
        self.object = {
            version: 0,
            privateKeyAlgorithm: privateKey.algorithm,
            privateKeyWrapped: wrappedData,
            attributes: {
                'id-sc-gostR3410-2001-publicKey': keyPair.publicKey.buffer
            }
        };
        return this;
    }

    async changePassword(oldKeyPassword: any, newKeyPassword: any): Promise<this> {
        const privateKey = await this.getPrivateKey(oldKeyPassword);
        return await this.setPrivateKey(privateKey, newKeyPassword);
    }

    async generate(req: any, keyPassword: any, keyAlgorithm: any): Promise<any> {
        if (!(req instanceof (cert.Request as any)))
            req = new (cert.Request as any)(req);
        // Generate request
        const key = await req.generate(keyAlgorithm);
        await this.setKey(key, keyPassword);
        return req;
    }
}

export class CryptoProKeyContainer {
    header: any;
    name: any;
    primary: any;
    masks: any;
    primary2: any;
    masks2: any;

    constructor(container?: any) {
        if (container) {
            this.header = (asn1.GostKeyContainer as any).decode(container.header);
            this.name = (asn1.GostKeyContainerName as any).decode(container.name);
            this.primary = (asn1.GostPrivateKeys as any).decode(container.primary);
            this.masks = (asn1.GostPrivateMasks as any).decode(container.masks);
            if (container.primary2 && container.masks2) {
                this.primary2 = (asn1.GostPrivateKeys as any).decode(container.primary2);
                this.masks2 = (asn1.GostPrivateMasks as any).decode(container.masks2);
            }
        }
    }

    // Helper functions within a closure context in original JS, here methods or local functions
    private static isKeySize512(algorithm: any) {
        return algorithm.name.indexOf('-512') >= 0 || algorithm.length === 512;
    }

    private static isVersion2012(algorithm: any) {
        return !((algorithm.name.indexOf('-94') >= 0 || algorithm.name.indexOf('-2001') >= 0 ||
                algorithm.version === 1994 || algorithm.version === 2001));
    }

    private static async derivePasswordKey(algorithm: any, password: any, salt: any) {
        var hash = this.isVersion2012(algorithm) ? 'GOST R 34.11-256' : 'GOST R 34.11-94/' + (algorithm.sBox || 'D-A'),
                derivation = { name: 'CPKDF', hash: hash, salt: salt, iterations: password ? 2000 : 2 };

        const subtle: any = (global as any).gostCrypto.subtle;
        // Import password
        const baseKey = await subtle.importKey('raw', passwordData(derivation, password),
                derivation, false, ['deriveKey', 'deriveBits']);
        // Derive key
        return await subtle.deriveKey(derivation, baseKey, 'GOST 28147',
                false, ['sign', 'verify', 'encrypt', 'decrypt']);
    }

    private static async computePasswordMAC(algorithm: any, password: any, salt: any) {
        var mac = expand({ name: 'GOST 28147-MAC' }, algorithm.encParams);
        const subtle: any = (global as any).gostCrypto.subtle;
        // Derive password
        const macKey = await this.derivePasswordKey(algorithm, password, salt);
        // Mac for 16 zero bytes
        return await subtle.sign(mac, macKey,
                new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    }

    private static async computeContainerMAC(algorithm: any, content: any) {
        var mac = expand({ name: 'GOST 28147-MAC' }, algorithm.encParams),
                keyData = new Uint8Array([// 32 zero bytes
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        const subtle: any = (global as any).gostCrypto.subtle;
        const macKey = await subtle.importKey('raw', keyData, mac, false, ['sign']);
        // Mac for content
        return await subtle.sign(mac, macKey, content.encode());
    }

    private static async computeMaskMAC(algorithm: any, mask: any, status: any) {
        // Import mask as key for MAC
        var mac = expand({ name: 'GOST 28147-MAC' }, algorithm.encParams),
                keyData = mask.byteLength === 64 ?
                new Uint8Array(new Uint8Array(mask, 32, 32)).buffer : mask;
        const subtle: any = (global as any).gostCrypto.subtle;
        const macKey = await subtle.importKey('raw', keyData, mac, false, ['sign']);
        // Verify MAC for maskStatus
        return await subtle.sign(mac, macKey, status);
    }

    private static async generateMasks(algorithm: any) {
        var wrapAlgorithm = expand(algorithm, { mode: 'MASK' }),
                mask: any, status = getSeed(12);
        wrapAlgorithm.name = wrapAlgorithm.name.replace('-DH', '');
        const subtle: any = (global as any).gostCrypto.subtle;
        const key = await subtle.generateKey(wrapAlgorithm, true, ['wrapKey', 'unwrapKey']);
        mask = await subtle.exportKey('raw', key);
        const hmac = await this.computeMaskMAC(algorithm, mask, status);
        return new (asn1.GostPrivateMasks as any)({
            mask: mask,
            randomStatus: status,
            hmacRandom: hmac
        });
    }

    private static async computeFP(privateKey: any) {
        // Generate key pair with predefined ukm for check public key
        const subtle: any = (global as any).gostCrypto.subtle;
        const keyPair = await subtle.generateKey(expand(privateKey.algorithm, { ukm: privateKey.buffer }), true, ['sign', 'verify']);
        return new Uint8Array(new Uint8Array(keyPair.publicKey.buffer, 0, 8)).buffer;
    }

    private static async unwrapKey(algorithm: any, encryptionKey: any, key: any, mask: any, fp: any) {
        var encryption = { name: 'GOST 28147-ECB', sBox: algorithm.encParams && algorithm.encParams.sBox },
        unwrapAlgorithm = expand(algorithm, { mode: 'MASK' }), privateKey: any;
        unwrapAlgorithm.name = unwrapAlgorithm.name.replace('-DH', '');
        var wrappedKey: any;

        const subtle: any = (global as any).gostCrypto.subtle;
        // Encrypt ukm data for private key
        const data = await subtle.decrypt(encryption, encryptionKey, key);
        wrappedKey = data;
        // Import mask key
        const unwrappingKey = await subtle.importKey('raw', mask, unwrapAlgorithm, false, ['sign', 'unwrapKey']);
        // Decide which algorithm unwraped key will have by looking into providers
        var unwrappedAlgorithm = algorithm;
        for (var p in providers) {
          if (providers[p].privateKey.id == algorithm.id) {
            unwrappedAlgorithm = expand({}, providers[p].publicKey);
            break;
          }
        }

        // Unwrap private key
        privateKey = await subtle.unwrapKey('raw', wrappedKey, unwrappingKey,
                unwrapAlgorithm, unwrappedAlgorithm, true, ['sign']);
        const computedFP = await this.computeFP(privateKey);
        // Check public key buffer
        if (!equalBuffers(computedFP, fp))
            throw new Error('Incorrect fp');

        return privateKey;
    }

    private static async wrapKey(algorithm: any, encryptionKey: any, privateKey: any, mask: any) {
        var encryption = { name: 'GOST 28147-ECB', sBox: algorithm.encParams && algorithm.encParams.sBox },
        wrapAlgorithm = expand(algorithm, { mode: 'MASK' });
        wrapAlgorithm.name = wrapAlgorithm.name.replace('-DH', '');

        const subtle: any = (global as any).gostCrypto.subtle;
        // Import mask key
        const wrappingKey = await subtle.importKey('raw', mask, wrapAlgorithm, false,
                ['sign', 'wrapKey']);
        // Wrap private key
        const wrappedKey = await subtle.wrapKey('raw', privateKey, wrappingKey, wrapAlgorithm);
        // Encrypt key
        return await subtle.encrypt(encryption, encryptionKey, wrappedKey);
    }

    private static async decryptKey(content: any, primary: any, masks: any, keyPassword: any, secondary: boolean) {
        var algorithm = content.primaryPrivateKeyParameters.privateKeyAlgorithm;
        if (algorithm.id.indexOf('tc26') > 0) {
          algorithm.encParams = expand({ sBox: 'E-Z' }, algorithm.encParams);
        }
        // Check format
        if (primary.hmacKey)
            throw new Error('Old key format');

        if (masks.randomStatus.byteLength < 12)
            throw new Error("Invalid random status length");

        // Import mask as key for MAC
        const hmac = await this.computeMaskMAC(algorithm, masks.mask, masks.randomStatus);
        if (!equalBuffers(hmac, masks.hmacRandom))
            throw new Error("Imita for mask is invalid");

        // Derive key
        const encryptionKey = await this.derivePasswordKey(algorithm, keyPassword, new Uint8Array(masks.randomStatus, 0, 12));
        // Unwrap keys
        if (secondary && primary.secondaryKey)
            return await this.unwrapKey(content.secondaryPrivateKeyParameters.privateKeyAlgorithm,
                    encryptionKey, primary.secondaryKey, masks.mask, content.secondaryFP);
        else
            return await this.unwrapKey(algorithm, encryptionKey, primary.primaryKey, masks.mask, content.primaryFP);
    }

    private static async encryptKey(algorithm: any, primary: any, masks: any, keyPassword: any, secondary: boolean, privateKey: any) {
        // Derive key
        const encryptionKey = await this.derivePasswordKey(algorithm, keyPassword, new Uint8Array(masks.randomStatus, 0, 12));
        // Wrap keys
        const encryptedKey = await this.wrapKey(algorithm, encryptionKey, privateKey, masks.mask);
        if (!primary)
            primary = new (asn1.GostPrivateKeys as any)();
        if (secondary) {
            primary.secondaryKey = encryptedKey;
        } else {
            primary.primaryKey = encryptedKey;
        }
        return primary;
    }

    async getKey(keyPassword: any, secondary: boolean): Promise<PKCS8> {
        const privateKey = await this.getPrivateKey(keyPassword, secondary);
        return await new PKCS8().setPrivateKey(privateKey);
    }

    async getPrivateKey(keyPassword: any, secondary: boolean): Promise<any> {
        var self: any = this, content = self.header.keyContainerContent;
        // Decrypt key
        try {
            return await (CryptoProKeyContainer as any).decryptKey(content, self.primary, self.masks, keyPassword, secondary);
        } catch (e) {
            if (self.primary2 && self.masks2)
                return await (CryptoProKeyContainer as any).decryptKey(content, self.primary2, self.masks2, keyPassword, secondary);
            else
                throw e;
        }
    }

    async getCertificate(secondary: boolean): Promise<any> {
        var self: any = this, content = self.header.keyContainerContent;
        if (secondary)
            return new (cert.X509 as any)(content.secondaryCertificate);
        else
            return new (cert.X509 as any)(content.primaryCertificate);
    }

    getContainerName(): string {
        return this.name.containerName;
    }

    async setKey(keyInfo: any, keyPassword: any, secondary: boolean, days?: number): Promise<this> {
        const privateKey = await new PKCS8(keyInfo).getPrivateKey();
        return await this.setPrivateKey(privateKey, keyPassword, secondary, days);
    }

    async setPrivateKey(privateKey: any, keyPassword: any, secondary: boolean, days?: number): Promise<this> {
        var self: any = this, content: any, algorithm: any;
        self.header = self.header || new (asn1.GostKeyContainer as any)({
            keyContainerContent: {
                containerAlgoritmIdentifier: {
                    algorithm: 'id-CryptoPro-GostPrivateKeys-V2-Full'
                },
                attributes: ['kccaReservePrimary', 'kccaPrimaryKeyAbsent'],
                extensions: {
                    keyValidity: {
                        notAfter: now(days || options.days)
                    }
                }
            }
        });
        content = self.header.keyContainerContent;
        // Set private key                    
        var keyParameters = secondary ? content.secondaryPrivateKeyParameters :
                content.primaryPrivateKeyParameters;
        if (!keyParameters) {
            algorithm = expand(privateKey.algorithm, {
                sBox: "D-A",
                encParams: {
                    block: "CFB",
                    sBox: "E-A",
                    keyMeshing: "CP"
                }
            });
            keyParameters = {
                attributes: ["pkaExportable", "pkaExchange", "pkaDhAllowed"],
                privateKeyAlgorithm: algorithm
            };
            if (secondary) {
                if (!content.primaryPrivateKeyParameters)
                    throw new Error('Primary key must be defined first');
                content.secondaryPrivateKeyParameters = keyParameters;
            } else {
                content.primaryPrivateKeyParameters = keyParameters;
                var absent = content.attributes.indexOf('kccaPrimaryKeyAbsent');
                if (absent >= 0)
                    content.attributes.splice(absent, 1);
            }
        } else
            algorithm = keyParameters.privateKeyAlgorithm;
        
        // Generate masks
        const promises: Promise<any>[] = [];
        [0, 1].forEach((i) => {
            var name = 'masks' + (i > 0 ? '2' : '');
            if (!self[name])
                promises.push((CryptoProKeyContainer as any).generateMasks(algorithm).then((masks: any) => {
                    self[name] = masks;
                }));
        });
        await Promise.all(promises);

        // Encrypt key
        const promises2: Promise<any>[] = [];
        [0, 1].forEach((i) => {
            var name = 'primary' + (i > 0 ? '2' : ''),
                    maskname = 'masks' + (i > 0 ? '2' : '');
            promises2.push((CryptoProKeyContainer as any).encryptKey(algorithm, self[name], self[maskname], keyPassword, secondary, privateKey).then((primary: any) => {
                self[name] = primary;
            }));
        });
        await Promise.all(promises2);

        // Compute FP for a private key
        const FP = await (CryptoProKeyContainer as any).computeFP(privateKey);
        if (secondary)
            content.secondaryFP = FP;
        else
            content.primaryFP = FP;

        // Compute password MAC
        var softPassword = content.attributes.indexOf('kccaSoftPassword');
        let hmac: any;
        if (keyPassword) {
            if (softPassword < 0)
                content.attributes.push('kccaSoftPassword');
            hmac = await (CryptoProKeyContainer as any).computePasswordMAC(algorithm, keyPassword, content.primaryFP);
        } else {
            if (softPassword >= 0)
                content.attributes.splice(softPassword, 1);
        }
        if (hmac)
            content.hmacPassword = hmac;
        // Calculate container MAC
        const containerHMAC = await (CryptoProKeyContainer as any).computeContainerMAC(algorithm, content);
        self.header.hmacKeyContainerContent = containerHMAC;
        return this;
    }

    async setCertificate(certificate: any, secondary: boolean, days?: number): Promise<this> {
        var self: any = this, content: any, algorithm: any;
        self.header = self.header || new (asn1.GostKeyContainer as any)({
            keyContainerContent: {
                containerAlgoritmIdentifier: {
                    algorithm: 'id-CryptoPro-GostPrivateKeys-V2-Full'
                },
                attributes: ['kccaReservePrimary', 'kccaPrimaryKeyAbsent'],
                extensions: {
                    keyValidity: {
                        notAfter: now(days || options.days)
                    }
                }
            }
        });
        content = self.header.keyContainerContent;
        certificate = new (cert.X509 as any)(certificate);
        algorithm = (content.primaryPrivateKeyParameters &&
                content.primaryPrivateKeyParameters.privateKeyAlgorithm) ||
                expand(certificate.subjectPublicKeyInfo.algorithm, {
                    sBox: "D-A",
                    encParams: {
                        block: "CFB",
                        sBox: "E-A",
                        keyMeshing: "CP"
                    }
                });
        const publicKey = await certificate.getPublicKey();
        if (secondary) {
            if (content.secondaryFP && !equalBuffers(content.secondaryFP,
                    new Uint8Array(publicKey.buffer, 0, content.secondaryFP.byteLength)))
                throw new Error('The public key of the certificate does not match the private key');
            content.secondaryCertificate = certificate;
        } else {
            if (content.primaryFP && !equalBuffers(content.primaryFP,
                    new Uint8Array(publicKey.buffer, 0, content.primaryFP.byteLength)))
                throw new Error('The public key of the certificate does not match the private key');
            content.primaryCertificate = certificate;
        }
        // Calculate container MAC
        const hmac = await (CryptoProKeyContainer as any).computeContainerMAC(algorithm, content);
        self.header.hmacKeyContainerContent = hmac;
        return this;
    }

    setContainerName(name: string): void {
        this.name = new (asn1.GostKeyContainerName as any)({ containerName: name });
    }

    async verify(keyPassword: any): Promise<this> {
        var self: any = this, content: any, algorithm: any;
        content = self.header.keyContainerContent;
        algorithm = content.primaryPrivateKeyParameters.privateKeyAlgorithm;
        // Verify container MAC
        const hmac = await (CryptoProKeyContainer as any).computeContainerMAC(algorithm, content);
        if (!equalBuffers(hmac, self.header.hmacKeyContainerContent))
            throw new Error("Container is not valid.");
        // Verify key password MAC
        var needPassword = content.attributes.indexOf('kccaSoftPassword') >= 0;
        if (!keyPassword && needPassword)
            throw new Error("Password is required");
        if (keyPassword && !needPassword)
            throw new Error("Password is not reqiured.");
        if (keyPassword) {
            // Derive password
            const hmacPass = await (CryptoProKeyContainer as any).computePasswordMAC(algorithm, keyPassword, content.primaryFP);
            if (!equalBuffers(hmacPass, content.hmacPassword))
                throw new Error("Password is not valid.");
        }
        return this;
    }

    async changePassword(oldKeyPassword: any, newKeyPassword: any): Promise<this> {
        var self: any = this, content: any;
        content = self.header.keyContainerContent;
        if (!content.primaryPrivateKeyParameters)
            throw new Error('Private key not yet defined');
        const privateKey = await this.getPrivateKey(oldKeyPassword, false);
        await this.setPrivateKey(privateKey, newKeyPassword, false);
        if (content.secondaryPrivateKeyParameters) {
            const secPrivateKey = await this.getPrivateKey(oldKeyPassword, true);
            await this.setPrivateKey(secPrivateKey, newKeyPassword, true);
        }
        return this;
    }

    async generate(req: any, keyPassword: any, keyAlgorithm: any): Promise<any> {
        if (!(req instanceof (cert.Request as any)))
            req = new (cert.Request as any)(req);
        // Generate request
        const key = await req.generate(keyAlgorithm);
        const keyInfo = key;
        await this.setKey(keyInfo, keyPassword, false);
        // Create the new certificate
        const certificate = new (cert.X509 as any)(req);
        await certificate.sign(keyInfo);
        await this.setCertificate(certificate, false);
        return req;
    }

    encode(format?: string): any {
        return {
            header: this.header.encode(format),
            name: this.name.encode(format),
            masks: this.masks.encode(format),
            primary: this.primary.encode(format),
            masks2: this.masks2.encode(format),
            primary2: this.primary2.encode(format)
        };
    }
}

export class ViPNetContainerEntry extends (asn1.ViPNetInfo as any) {
    keyPart: any;

    constructor(entry?: any) {
        super(entry || {
            version: 3,
            keyInfo: {
                keyClass: 1,
                keyType: 43556,
                flags: 1
            },
            defenceKeyInfo: {
                keyClass: 1024,
                keyType: 24622,
                keyUID: getSeed(32),
                flags: -2147483648
            }
        });
    }

    private static async getKeyPassword(keyPassword: any) {
        if (keyPassword === undefined)
            keyPassword = '';
        // Generate key data
        var passwordDataBytes = coding.Chars.decode(keyPassword, 'win1251'), keyData: any;
        const subtle: any = (global as any).gostCrypto.subtle;
        keyData = await subtle.digest('GOST R 34.11-94', passwordDataBytes);
        // Generate mask data
        var secodeData = new Uint8Array(passwordDataBytes.byteLength + keyData.byteLength);
        secodeData.set(new Uint8Array(passwordDataBytes), 0);
        secodeData.set(new Uint8Array(keyData), passwordDataBytes.byteLength);
        const maskData = await subtle.digest('GOST R 34.11-94', secodeData);
        // Remove mask
        const unwrappingKey = await subtle.importKey('raw', maskData, 'GOST 28147', false, ['unwrapKey']);
        // Unwrap secret key
        return await subtle.unwrapKey('raw', keyData, unwrappingKey,
                'GOST 28147-MASK/VN', 'GOST 28147-89',
                'false', ['encrypt', 'decrypt', 'sign', 'verify']);
    }

    async getPrivateKey(keyPassword: any): Promise<any> {
        var self: any = this, keyPart: any, encryptedKey: any;
        const subtle: any = (global as any).gostCrypto.subtle;
        
        const key = !keyPassword || typeof keyPassword === 'string' ?
                await (ViPNetContainerEntry as any).getKeyPassword(keyPassword) : keyPassword;
        keyPassword = key;
        // Verify password    
        keyPart = self.keyPart;
        encryptedKey = new Uint8Array(keyPart, 0, keyPart.byteLength - 4 - 8);
        var macKey = new Uint8Array(keyPart, encryptedKey.byteLength, 4),
                encodedKeyInfo = self.keyInfo.encode(),
                data = new Uint8Array(encryptedKey.byteLength + encodedKeyInfo.byteLength);
        data.set(new Uint8Array(encryptedKey), 0);
        data.set(new Uint8Array(encodedKeyInfo), encryptedKey.byteLength);
        const result = await subtle.verify({ name: 'GOST 28147-89-MAC' }, keyPassword, macKey, data);
        if (!result)
            throw new Error('Invalid key password');
        var iv = new Uint8Array(keyPart, keyPart.byteLength - 8, 8);
        // Decrypt key data
        const keyData = await subtle.decrypt({ name: 'GOST 28147-89-CFB', iv: iv }, keyPassword, encryptedKey);
        var l2 = keyData.byteLength / 2;
        if ((self.keyInfo.keyClass & 0x3) === 0) {
            // Secret key. Remove mask and import
            const unwrappingKey = await subtle.importKey('raw', new Int32Array(keyData, l2, l2), 'GOST 28147', false,
                    ['unwrapKey']);
            // Unwrap secret key
            return await subtle.unwrapKey('raw', new Int32Array(keyData, 0, l2), unwrappingKey,
                    'GOST 28147-MASK/VN', 'GOST 28147-89',
                    'false', ['encrypt', 'decrypt', 'sign', 'verify']);
        } else {
            // Private key
            var algorithm = self.keyInfo.algorithm ||
                    (self.certificate && self.certificate.subjectPublicKeyInfo.algorithm);
            if (!algorithm)
                throw new Error('Algorithm is not specified');
            var unwrapAlgorithm = expand(algorithm, { mode: 'MASK', procreator: 'VN' });
            unwrapAlgorithm.name = unwrapAlgorithm.name.replace('-DH', '');
            var wrapped = new Uint8Array(keyData, 0, l2),
                    mask = new Uint8Array(keyData, l2, l2);
            // Import mask key
            const unwrappingKey = await subtle.importKey('raw', mask, unwrapAlgorithm, false, ['sign', 'unwrapKey']);
            // Unwrap private key
            const privateKey = await subtle.unwrapKey('raw', wrapped, unwrappingKey, unwrapAlgorithm, algorithm, true, ['sign', 'deriveBits', 'deriveKey']);
            // Generate key pair
            let keyPair: any;
            if (self.publicKey)
                keyPair = await subtle.generateKey(expand(privateKey.algorithm, { ukm: privateKey.buffer }),
                        privateKey.extractable, privateKey.usages);
            else
                keyPair = { privateKey: privateKey };
            // Compare public key
            if (self.publicKey && !equalBuffers(keyPair.publicKey.buffer, self.publicKey))
                throw new Error('Check public key failed');
            return keyPair.privateKey;
        }
    }

    async setPrivateKey(privateKey: any, keyPassword: any, days?: number): Promise<this> {
        var self: any = this, wrapAlgorithm: any, wrappingKey: any, keyData: any, keyPart: any;
        const subtle: any = (global as any).gostCrypto.subtle;

        const key = !keyPassword || typeof keyPassword === 'string' ?
                await (ViPNetContainerEntry as any).getKeyPassword(keyPassword) : keyPassword;
        keyPassword = key;
        var algorithm = privateKey.algorithm;
        self.keyInfo.algorithm = algorithm;
        self.keyInfo.serialNumber = getSeed(16);
        self.keyInfo.keyUID = getSeed(8);
        self.keyInfo.validity = {
            notBefore: today(),
            notAfter: today(days || options.days)
        };
        if (privateKey.type === 'private') {
            // Generate mask
            wrapAlgorithm = expand(algorithm, { mode: 'MASK', procreator: 'VN' });
            wrapAlgorithm.name = wrapAlgorithm.name.replace('-DH', '');
            self.keyInfo.keyClass = 1;
            self.keyInfo.keyType = 43556;
            // Generate public key
            const keyPair = await subtle.generateKey(expand(algorithm, { ukm: privateKey.buffer }), true,
                    ['sign', 'verify']);
            self.publicKey = keyPair.publicKey.buffer;
            // Check certificate
            if (self.certificate) {
                var spki = self.certificate.subjectPublicKeyInfo;
                const pubKey = await subtle.importKey('spki', spki.encode(), spki.algorithm, true, ['verify']);
                if (pubKey && !equalBuffers(pubKey.buffer, self.publicKey))
                    delete self.certificate; // Remove not valid certificate
            }
        } else if (privateKey.type === 'secret') {
            wrapAlgorithm = 'GOST 28147/MASK/VN';
            delete self.certificate;
            delete self.publicKey;
            self.keyInfo.keyClass = 64;
            self.keyInfo.keyType = 24622;
        } else
            throw new Error('Invalid key type');

        // Generate mask
        wrappingKey = await subtle.generateKey(wrapAlgorithm, true, ['wrapKey', 'unwrapKey']);
        // Wrap private key with mask
        const wrapped = await subtle.wrapKey('raw', privateKey, wrappingKey, wrapAlgorithm);
        keyData = new Uint8Array(wrapped.byteLength * 2);
        keyData.set(new Uint8Array(wrapped));
        const rawWrappingKey = await subtle.exportKey('raw', wrappingKey);
        keyData.set(new Uint8Array(rawWrappingKey), wrapped.byteLength);
        keyPart = new Uint8Array(keyData.byteLength + 12);
        // Encrypt key
        var encyption = { name: 'GOST 28147-CFB', iv: getSeed(8) };
        keyPart.set(new Uint8Array(encyption.iv), keyPart.byteLength - 8);
        const encryptedKey = await subtle.encrypt(encyption, keyPassword, keyData);
        keyPart.set(new Uint8Array(encryptedKey));
        // Calculate MAC
        var encodedKeyInfo = self.keyInfo.encode(),
                data = new Uint8Array(encryptedKey.byteLength + encodedKeyInfo.byteLength);
        data.set(new Uint8Array(encryptedKey), 0);
        data.set(new Uint8Array(encodedKeyInfo), encryptedKey.byteLength);
        const macKey = await subtle.sign({ name: 'GOST 28147-89-MAC' }, keyPassword, data);
        keyPart.set(new Uint8Array(macKey), keyPart.byteLength - 12);
        self.keyPart = keyPart.buffer;
        return this;
    }

    encode(format?: string): any {
        var header = super.encode(),
                result = new Uint8Array(8 + header.byteLength + this.keyPart.byteLength);
        set32(result.buffer, 0, 4 + header.byteLength + this.keyPart.byteLength);
        result.set(new Uint8Array(header), 4);
        set32(result.buffer, 4 + header.byteLength, this.keyPart.byteLength);
        result.set(new Uint8Array(this.keyPart), 8 + header.byteLength);
        if (format === 'PEM')
            return coding.Base64.encode(result.buffer);
        return result.buffer;
    }

    static decode(entry: any): any {
        if (typeof entry === 'string')
            entry = coding.Base64.decode(entry);
        entry = buffer(entry);
        // Entry size 
        var entrySize = get32(entry, 0);
        if (entry.byteLength !== entrySize + 4)
            throw new Error('Invalid container entry size');
        // Decode header info
        var source = coding.BER.decode(new Uint8Array(entry, 4, entrySize));
        var result = (asn1.ViPNetInfo as any).decode.call(this, source);
        // Decode key info
        var headerSize = source.header.byteLength + source.content.byteLength,
                keyPartSize = get32(entry, 4 + headerSize);
        if (entry.byteLength !== headerSize + keyPartSize + 8)
            throw new Error('Invalid container key part size');
        result.keyPart = new Uint8Array(new Uint8Array(entry, headerSize + 8, keyPartSize)).buffer;
        return result;
    }
}

export class ViPNetContainer {
    fileType: string;
    fileVersion: number;
    applicationHeader: any;
    entries: any[];

    constructor(container?: any) {
        if (container && (container instanceof ArrayBuffer ||
                container.buffer instanceof ArrayBuffer ||
                typeof container === 'string'))
            this.decode(container);
        else {
            container = container || {};
            this.fileType = container.fileType || 'ITCS';
            this.fileVersion = container.fileVersion || 0x10;
            if (container.applicationHeader)
                this.applicationHeader = container.applicationHeader;
            this.entries = container.entries || [];
        }
    }

    async getCertificate(index?: number): Promise<any> {
        var entry = this.entries[index || 0];
        if (!entry)
            throw new Error('Entry not defined');
        if (entry.certificate)
            return new (cert.X509 as any)(entry.certificate);
    }

    async getKey(keyPassword: any, index?: number): Promise<PKCS8> {
        const privateKey = await this.getPrivateKey(keyPassword, index);
        return await new PKCS8().setPrivateKey(privateKey);
    }

    async getPrivateKey(keyPassword: any, index?: number): Promise<any> {
        var entry = this.entries[index || 0];
        if (!entry)
            throw new Error('Entry not defined');
        return await entry.getPrivateKey(keyPassword);
    }

    async setCertificate(certificate: any, index?: number): Promise<this> {
        var entry = this.entries[index || 0] ||
                (this.entries[index || 0] = new ViPNetContainerEntry());
        certificate = new (cert.X509 as any)(certificate);
        if (entry.publicKey) {
            const publicKey = await certificate.getPublicKey();
            if (!equalBuffers(entry.publicKey, publicKey.buffer))
                throw new Error('Invalid certificate for private key');
        }
        entry.certificate = certificate;
        return this;
    }

    async setKey(keyInfo: any, keyPassword: any, index?: number, days?: number): Promise<this> {
        const privateKey = await new PKCS8(keyInfo).getPrivateKey();
        return await this.setPrivateKey(privateKey, keyPassword, index, days);
    }

    async setPrivateKey(privateKey: any, keyPassword: any, index?: number, days?: number): Promise<this> {
        var entry = this.entries[index || 0] ||
                (this.entries[index || 0] = new ViPNetContainerEntry());
        await entry.setPrivateKey(privateKey, keyPassword, days);
        return this;
    }

    async changePassword(oldKeyPassword: any, newKeyPassword: any): Promise<this> {
        const privateKey = await this.getPrivateKey(oldKeyPassword);
        return await this.setPrivateKey(privateKey, newKeyPassword);
    }

    async generate(req: any, keyPassword: any, keyAlgorithm: any): Promise<any> {
        if (!(req instanceof (cert.Request as any)))
            req = new (cert.Request as any)(req);
        // Generate request
        const key = await req.generate(keyAlgorithm);
        const keyInfo = key;
        await this.setKey(keyInfo, keyPassword);
        // Create the new certificate
        const certificate = new (cert.X509 as any)(req);
        await certificate.sign(keyInfo);
        await this.setCertificate(certificate);
        return req;
    }

    encode(format?: string): any {
        // Encode entries
        var entries: any[] = [], entriesSize = 0;
        this.entries.forEach(function (entry) {
            var encoded = entry.encode();
            entriesSize += encoded.byteLength;
            entries.push(encoded);
        });
        var headerSize = this.applicationHeader ? this.applicationHeader.byteLength : 0,
                result = new Uint8Array(12 + headerSize + entriesSize);
        result.set(new Uint8Array(coding.Chars.decode(this.fileType, 'ascii')));
        set32(result.buffer, 4, this.fileVersion);
        set32(result.buffer, 8, headerSize);
        if (headerSize > 0)
            result.set(new Uint8Array(this.applicationHeader), 12);
        var offset = 12 + headerSize;
        entries.forEach(function (entry) {
            result.set(new Uint8Array(entry), offset);
            offset += entry.byteLength;
        });
        if (format === 'PEM')
            return coding.Base64.encode(result.buffer);
        return result.buffer;
    }

    decode(container: any): void {
        const decoded = (ViPNetContainer as any).decode(container);
        this.fileType = decoded.fileType;
        this.fileVersion = decoded.fileVersion;
        if (decoded.applicationHeader)
            this.applicationHeader = decoded.applicationHeader;
        this.entries = decoded.entries;
    }

    static decode(container: any): any {
        if (typeof container === 'string')
            container = coding.Base64.decode(container);
        container = buffer(container);
        // File type
        var fileType = coding.Chars.encode(new Uint8Array(container, 0, 4), 'ascii');
        if (fileType !== 'ITCS' && fileType !== 'PKEY' && fileType !== '_CCK' && fileType !== '_LCK')
            throw new Error('Unsupported ViPNet container type');
        // File version
        var fileVersion = get32(container, 4),
                i = fileVersion >>> 16, j = fileVersion & 0xffff;
        if ((i !== 0 && i !== 1) || j > 0xff)
            throw new Error('Unsupported ViPNet container version');
        // File header
        var headerSize = get32(container, 8), applicationHeader;
        if (headerSize > 0)
            applicationHeader = buffer(new Uint8Array(container, 12, headerSize));
        // Read entries
        var offset = 12 + headerSize, entries = [];
        while (offset < container.byteLength) {
            // Entry size
            var entrySize = get32(container, offset);
            // Decode entry
            entries.push(ViPNetContainerEntry.decode(
                    new Uint8Array(container, offset, entrySize + 4)));
            offset = offset + entrySize + 4;
        }
        return new ViPNetContainer({
            fileType: fileType,
            fileVersion: fileVersion,
            applicationHeader: applicationHeader,
            entries: entries
        });
    }
}

export class PKCS12 extends (asn1.PFX as any) {
    constructor(store?: any) {
        super(store || {
            version: 3,
            authSafe: {
                contentType: 'data'
            }
        });
    }

    private static async calcHMAC(derivation: any, password: any, content: any) {
        var hmac = { name: 'HMAC', hash: derivation.hash };
        const subtle: any = (global as any).gostCrypto.subtle;
        // Import password for key generation 
        const passwordKey = await subtle.importKey('raw', passwordData(derivation, password),
                derivation, false, ['deriveKey']);
        // Generate key from password. 
        const integrityKey = await subtle.deriveKey(derivation, passwordKey, hmac, false, ['sign']);
        // Sign MAC 
        return await subtle.sign(hmac, integrityKey, content);
    }

    private static async verifyHMAC(derivation: any, password: any, digest: any, content: any) {
        const test = await this.calcHMAC(derivation, password, content);
        if (!equalBuffers(digest, test))
            throw new Error('Invalid password, MAC is not verified');
    }

    async sign(password: any, digestAlgorithm?: any): Promise<this> {
        if (password) {
            // Define digeset algorithm
            var hash: any, derivation: any, digestProvider: any;
            if (digestAlgorithm)
                digestProvider = providers[digestAlgorithm];
            else
                digestAlgorithm = providers[options.providerName].digest;
            if (digestProvider) {
                hash = digestProvider.digest;
                derivation = digestProvider.derivation;
            } else {
                hash = digestAlgorithm;
                derivation = { name: 'PFXKDF', hash: hash, iterations: 2000 };
            }
            // Add salt
            derivation = expand(derivation, { salt: getSeed(saltSize(hash)), diversifier: 3 });
            // Sign HMAC
            var content = this.authSafe.content;
            const digest = await (PKCS12 as any).calcHMAC(derivation, password, content);
            this.macData = {
                mac: {
                    digestAlgorithm: hash,
                    digest: digest
                },
                macSalt: derivation.salt,
                iterations: derivation.iterations
            };
        }
        return this;
    }

    async verify(password: any): Promise<this> {
        var authSafe = this.authSafe, derivation: any;
        if (authSafe.contentType === 'data') {
            // Check MAC 
            if (this.macData) {
                if (!password)
                    throw new Error('Password must be defined for the MAC verification');
                derivation = {
                    name: 'PFXKDF',
                    hash: this.macData.mac.digestAlgorithm,
                    salt: this.macData.macSalt,
                    iterations: this.macData.iterations,
                    diversifier: 3
                };
                var content = this.authSafe.content, digest = this.macData.mac.digest;
                // Verify HMAC with PFXKDF (PKCS#12)
                try {
                    await (PKCS12 as any).verifyHMAC(derivation, password, digest, content);
                } catch (e) {
                    // Verify HMAC with PBKDF2 (TC 26, PKCS#5)
                    derivation.name = 'PBKDF2';
                    await (PKCS12 as any).verifyHMAC(derivation, password, digest, content);
                }
            } // No check with MAC
        } else
            throw new Error('Unsupported format');
        return this;
    }
}

export class KeyStore {
    entries: Record<string, any> = {};

    constructor(entries?: any) {
        if (entries)
            for (var name in entries)
                this.setEntry(name, entries[name]);
    }

    aliases(): string[] {
        var result = [];
        for (var name in this.entries)
            result.push(name);
        return result;
    }

    containsAlias(alias: string): boolean {
        return !!this.entries[alias];
    }

    deleteEntry(alias: string): void {
        delete this.entries[alias];
    }

    setEntry(alias: string, entry: any): void {
        var r: any = {};
        // Keys
        if (entry.key) {
            try {
                r.key = new PKCS8(entry.key); // Private key
            } catch (e) {
                try {
                    r.key = new PKCS8Encrypted(entry.key); // Encrypted private key
                } catch (e1) {
                    if (entry.key instanceof ArrayBuffer)
                        r.key = entry.key; // Secret key
                    else
                        throw new Error('Unknown Key format');
                }
            }
        }
        // Certs
        if (entry.certs) {
            var certs = entry.certs instanceof Array ? entry.certs : [entry.certs];
            for (var i = 0; i < certs.length; i++) {
                try {
                    certs[i] = new (cert.X509 as any)(certs[i]);
                } catch (e) {
                }
            }
            r.certs = certs;
        }
        // CRLs
        if (entry.crls) {
            var crls = entry.crls instanceof Array ? entry.crls : [entry.crls];
            for (var i = 0; i < crls.length; i++) {
                try {
                    crls[i] = new (cert.CRL as any)(crls[i]);
                } catch (e) {
                }
            }
            r.crls = crls;
        }
        this.entries[alias] = r;
    }

    getEntry(alias: string): any {
        return this.entries[alias];
    }

    async load(store: any, password?: any): Promise<this> {
        var self: any = this;
        // Verify store file
        store = new PKCS12(store);
        await store.verify(password);
        if (store.authSafe.contentType !== 'data')
            throw new Error('Unsupported PFX format');
        var authSafe = (asn1.AuthenticatedSafe as any).decode(store.authSafe.content).object,
                promises: Promise<any>[] = [];
        // Decrypt encrypted content
        authSafe.forEach(function (info: any) {
            if (info.contentType === 'data')
                promises.push(Promise.resolve(new (cms.DataContentInfo as any)(info)));
            else if (info.contentType === 'encryptedData')
                promises.push(new (cms.EncryptedDataContentInfo as any)(info).getEnclosed(password));
            else
                throw new Error('Unsupported PFX format');
        });
        const contents = await Promise.all(promises);
        // Read bags
        var entries: any = {};
        contents.forEach(function (info) {
            var bags = (asn1.SafeContents as any).decode(info.content).object;
            bags.forEach(function (bag: any) {
                var keyId = coding.Hex.encode((bag.bagAttributes && bag.bagAttributes.localKeyId)
                        || getSeed(4), true), entry = entries[keyId] || (entries[keyId] = {});
                switch (bag.bagId) {
                    case 'keyBag':
                        entry.key = new PKCS8(bag.bagValue);
                        break;
                    case 'pkcs8ShroudedKeyBag':
                        entry.key = new PKCS8Encrypted(bag.bagValue);
                        break;
                    case 'secretBag':
                        if (bag.bagValue.secretTypeId === 'secret')
                            entry.key = bag.bagValue.secretValue;
                        break;
                    case 'certBag':
                        var certs = entry.certs || (entry.certs = []);
                        if (bag.bagValue.certId === 'x509Certificate')
                            certs.push(new (cert.X509 as any)(bag.bagValue.certValue));
                        break;
                    case 'crlBag':
                        var crls = entry.crls || (entry.crls = []);
                        if (bag.bagValue.crlId === 'x509CRL')
                            crls.push(new (cert.CRL as any)(bag.bagValue.crlValue));
                        break;
                }
                if (bag.bagAttributes && bag.bagAttributes.friendlyName)
                    entry.friendlyName = bag.bagAttributes.friendlyName;
            });
        });
        // Decrypt keys
        var promises2: Promise<any>[] = [];
        for (var name in entries)
            promises2.push((async (entry) => {
                // Try to decrypt private key
                if (entry.key instanceof PKCS8Encrypted) {
                    try {
                        const key = await entry.key.getKey(password);
                        entry.key = key;
                        return entry;
                    } catch (e) {
                        return entry;
                    }
                } else
                    return entry;
            })(entries[name]));
        const entriesResults = await Promise.all(promises2);
        // Set alias names
        entriesResults.forEach(function (entry) {
            var friendlyName = entry.friendlyName;
            if (friendlyName) {
                delete entry.friendlyName;
                self.entries[friendlyName] = entry;
            } else
                self.entries[generateUUID()] = entry;
        });
        return this;
    }

    async store(password: any, digestAlgorithm?: any, encryptionAlgortihm?: any): Promise<any> {
        var self: any = this, keys: any[] = [], contents: any[] = [], authSafe: any[] = [];
        // Define encryption algorithm
        if (encryptionAlgortihm)
            encryptionAlgortihm = providers[encryptionAlgortihm] ?
                    providers[encryptionAlgortihm].pbes : encryptionAlgortihm;
        else if (digestAlgorithm)
            encryptionAlgortihm = providers[digestAlgorithm] ?
                    providers[digestAlgorithm].pbes : providers[options.providerName].pbes;
        else
            encryptionAlgortihm = providers[options.providerName].pbes;
        
        // Prepare keys and certs
        var index = 1;
        for (var name in self.entries) {
            var keyId = new Uint32Array([index]), entry = self.entries[name];
            if (entry.key) {
                ((key, attributes) => {
                    if (key instanceof ArrayBuffer)
                        contents.push({
                            bagId: 'secretBag',
                            bagValue: {
                                secretTypeId: 'secret',
                                secretValue: key,
                                bagAttributes: attributes
                            }
                        });
                    else if (key instanceof PKCS8) {
                        if (encryptionAlgortihm && password)
                            keys.push(new PKCS8Encrypted().setKey(key, password, encryptionAlgortihm).then(function (encryptedKey) {
                                return {
                                    bagId: 'pkcs8ShroudedKeyBag',
                                    bagValue: encryptedKey,
                                    bagAttributes: attributes
                                };
                            }));
                        else
                            keys.push({
                                bagId: 'keyBag',
                                bagValue: key,
                                bagAttributes: attributes
                            });
                    } else if (key instanceof PKCS8Encrypted)
                        keys.push({
                            bagId: 'pkcs8ShroudedKeyBag',
                            bagValue: key,
                            bagAttributes: attributes
                        });
                })(entry.key, {
                    localKeyId: keyId,
                    friendlyName: name
                });
            }
            if (entry.certs) {
                entry.certs.forEach(function (certificate: any) {
                    var attributes = { localKeyId: keyId };
                    if (certificate instanceof (cert.X509 as any))
                        contents.push({
                            bagId: 'certBag',
                            bagValue: {
                                certId: 'x509Certificate',
                                certValue: certificate
                            },
                            bagAttributes: attributes
                        });
                });
            }
            if (entry.crls) {
                entry.crls.forEach(function (crl: any) {
                    var attributes = { localKeyId: keyId };
                    if (crl instanceof (cert.CRL as any))
                        contents.push({
                            bagId: 'crlBag',
                            bagValue: {
                                crlId: 'x509CRL',
                                crlValue: crl
                            },
                            bagAttributes: attributes
                        });
                });
            }
        }
        // Encrypt keys
        let bags: any;
        if (keys.length > 0)
            bags = await Promise.all(keys);
        
        if (bags) {
            var keyContents = (asn1.SafeContents as any).encode(bags);
            authSafe.push(new (cms.DataContentInfo as any)({
                contentType: 'data',
                content: keyContents
            }));
        }

        // Encrypt certificates and crls
        if (contents.length > 0) {
            contents = (asn1.SafeContents as any).encode(contents);
            let enclosed: any;
            if (encryptionAlgortihm && password)
                enclosed = await new (cms.EncryptedDataContentInfo as any)().encloseContent(
                        contents, password, encryptionAlgortihm);
            else
                enclosed = await new (cms.DataContentInfo as any)().encloseContent(contents);
            authSafe.push(enclosed);
        }

        // Set enclosed data
        const authSafeObj = new (asn1.AuthenticatedSafe as any)(authSafe);
        var store = new PKCS12();
        store.authSafe = {
            contentType: 'data',
            content: authSafeObj.encode()
        };
        // Return new PKCS12 with enclosed authenificated content
        return await store.sign(password, digestAlgorithm);
    }
}

export class GostKeys {
    options = options;
    PKCS8 = PKCS8;
    PKCS8Encrypted = PKCS8Encrypted;
    SignalComKeyContainer = SignalComKeyContainer;
    SignalComPrivateKeyInfo = SignalComPrivateKeyInfo;
    CryptoProKeyContainer = CryptoProKeyContainer;
    ViPNetContainerEntry = ViPNetContainerEntry;
    ViPNetContainer = ViPNetContainer;
    PKCS12 = PKCS12;
    KeyStore = KeyStore;
}

const options = {
    providerName: 'CP-01',
    days: 7305
};
