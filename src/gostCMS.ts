/**
 * @file Implements the Cryptographic Message Syntax as specified in RFC-2630.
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
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 * 
 * 1. Redistributions of source code must retain the above copyright notice, this 
 *    list of conditions and the following disclaimer.
 *    
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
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
import { GostSecurity } from './gostSecurity';
import { GostCoding } from './gostCoding';

const asn1 = new GostASN1();
const cert = new GostCert();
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

// True if equal numbers
var equalNumbers = (function () {
    // Convert number to bigendian hex string
    var hex = function (s: any) {
        var t = typeof s;
        return t === 'undefined' || s === '' ? '0' :
                t === 'number' || s instanceof Number ? s.toString(16).toLowerCase() :
                s.toString().replace('0x', '').toLowerCase();
    };
    // Zero left padding
    var lpad = function (s: string, size: number) {
        return (new Array(size + 1).join('0') + s).slice(-size);
    };
    return function (s1: any, s2: any) {
        s1 = hex(s1);
        s2 = hex(s2);
        var len = Math.max(s1.length, s2.length);
        return lpad(s1, len) === lpad(s2, len);
    };
})();

// Check equal names
function equalNames(name1: any, name2: any): boolean {
    for (var key in name1)
        if (name1[key] !== name2[key])
            return false;
    for (var key in name2)
        if (name1[key] !== name2[key])
            return false;
    return true;
}

// Add unique value to array
function addUnique(array: any[], item: any, comparator: (a: any, b: any) => boolean) {
    var found = false;
    for (var i = 0, n = array.length; i < n; i++)
        if (comparator(array[i], item)) {
            found = true;
            break;
        }
    if (!found)
        array.push(item);
}

// Set content data
function setContentData(object: any, data: any) {
    var content = object.content;
    switch (object.contentType) {
        case 'data':
            object.content = data.content;
            break;
        case 'digestedData':
        case 'signedData':
        case 'authData':
            content.encapContentInfo = {
                eContentType: data.contentType,
                eContent: data.content
            };
            break;
        case 'envelopedData':
        case 'encryptedData':
            content.encryptedContentInfo = {
                contentType: data.contentType,
                encryptedContent: data.content
            };
            break;
    }
}

// Get content data
function getContentData(object: any): any {
    var content = object.content;
    switch (object.contentType) {
        case 'data':
            return {
                contentType: object.contentType,
                content: object.content
            };
        case 'digestedData':
        case 'signedData':
        case 'authData':
            var encap = content.encapContentInfo;
            return {
                contentType: encap.eContentType,
                content: encap.eContent
            };
        case 'envelopedData':
        case 'encryptedData':
            var enc = content.encryptedContentInfo;
            return {
                contentType: enc.contentType,
                content: enc.encryptedContent
            };
    }
}

// Check content info type
function checkContentInfo(contentInfo: any): any {
    var content, contentType;
    if (contentInfo) {
        if (typeof contentInfo === 'string')
            try {
                contentInfo = coding.PEM.decode(contentInfo);
            } catch (e1) {
                contentInfo = coding.Chars.decode(contentInfo);
            }
        if (contentInfo instanceof ArrayBuffer)
            try {
                contentInfo = (asn1.ContentInfo as any).decode(contentInfo);
            } catch (e) {
                contentInfo = { contentType: 'data', content: contentInfo };
            }
        contentType = contentInfo.contentType;
        if (!contentType)
            throw new Error('Invalid content object');
        content = contentInfo.content;
        if (!(content instanceof ArrayBuffer))
            content = content.encode();
        return { contentType: contentType, content: content };
    } else
        contentInfo = { contentType: 'data' };
    return contentInfo;
}

function createContentInfo(contentInfo: any): any {
    try {
        // Some provider has mistake to envelop ContentInfo enstead 
        // content field of ContentInfo
        contentInfo = new (asn1.ContentInfo as any)(contentInfo.content, true);
    } catch (e) {
    }
    // Create situable content info object
    switch (contentInfo.contentType) {
        case 'data':
            return new DataContentInfo(contentInfo);
        case 'digestedData':
            return new DigestedDataContentInfo(contentInfo);
        case 'signedData':
            return new SignedDataContentInfo(contentInfo);
        case 'encryptedData':
            return new EncryptedDataContentInfo(contentInfo);
        case 'envelopedData':
            return new EnvelopedDataContentInfo(contentInfo);
        default:
            return new (asn1.ContentInfo as any)(contentInfo);
    }
}

function matchCert(id: any, cert: any) {
    return (id instanceof ArrayBuffer ? cert.extensions &&
            equalBuffers(id, cert.extensions.subjectKeyIdentifier) :
            equalNames(cert.issuer, id.issuer) &&
            equalNumbers(cert.serialNumber, id.serialNumber));
}

// Salt size
function saltSize(algorithm: any) {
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
function passwordData(derivation: any, password: any) {
    if (!password)
        return new ArrayBuffer(0);
    if (password instanceof ArrayBuffer)
        return password;
    if (typeof password !== 'string')
        throw new Error('The password must be string or raw data type');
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

export class DataContentInfo extends (asn1.ContentInfo as any) {
    isDetached: boolean = false;

    constructor(contentInfo?: any, defaultSet?: any) {
        super(contentInfo || defaultSet || { contentType: 'data' });
        if (defaultSet && this.contentType !== (defaultSet.contentType || 'data'))
            throw new Error('Invalid content type');
    }

    writeDetached(createDetached: boolean) {
        // Define external signature mode
        this.isDetached = createDetached;
    }

    encode(format?: string): any {
        if (this.isDetached) {
            var data = getContentData(this);
            setContentData(this, { contentType: data.contentType });
            var result = super.encode(format);
            setContentData(this, data);
            return result;
        } else
            return super.encode(format);
    }

    async encloseContent(contentInfo: any): Promise<this> {
        this.setEnclosed(contentInfo);
        return this;
    }

    setEnclosed(contentInfo: any) {
        setContentData(this, checkContentInfo(contentInfo));
    }

    getEnclosed(): any {
        return createContentInfo(getContentData(this));
    }
}

export class DigestedDataContentInfo extends DataContentInfo {
    constructor(contentInfo?: any) {
        super(contentInfo, {
            contentType: 'digestedData',
            version: 0,
            digestAlgorithm: providers[options.providerName].digest,
            encapContentInfo: {
                eContentType: 'data'
            },
            digest: new ArrayBuffer(0)
        });
    }

    async encloseContent(contentInfo: any, digestAlgorithm?: any): Promise<any> {
        // Set enclosed data
        this.setEnclosed(contentInfo);

        // Define digest algorithm
        if (digestAlgorithm) {
            var digestProvider = providers[digestAlgorithm];
            this.digestAlgorithm = (digestProvider && digestProvider.digest) || digestAlgorithm;
        }

        // Calculate digest
        const subtle: any = (global as any).gostCrypto.subtle;
        const digest = await subtle.digest(this.digestAlgorithm, this.encapContentInfo.eContent);
        this.digest = digest;
    }

    async verify(contentInfo?: any): Promise<any> {
        // Append attached
        if (contentInfo)
            this.setEnclosed(contentInfo);

        // Check data
        var dataToVerify = this.encapContentInfo &&
                this.encapContentInfo.eContent;
        if (!dataToVerify)
            throw new Error('Detached content is not found');

        // Calculate digest
        const subtle: any = (global as any).gostCrypto.subtle;
        const digest = await subtle.digest(this.digestAlgorithm, this.encapContentInfo.eContent);
        if (!equalBuffers(digest, this.digest))
            throw Error('Message digest is not verified');
        // Return content
        return createContentInfo({
            contentType: this.encapContentInfo.eContentType,
            content: this.encapContentInfo.eContent
        });
    }
}

export class SignedDataContentInfo extends DataContentInfo {
    constructor(contentInfo?: any) {
        super(contentInfo, {
            contentType: 'signedData',
            version: 1,
            digestAlgorithms: [],
            encapContentInfo: {
                eContentType: 'data'
            },
            signerInfos: []
        });
    }

    async addSignature(signerKey: any, signerCert: any, signedAttrs?: any, unsignedAttrs?: any): Promise<void> {
        var signerInfo: any, dataToSign: any, signerCertChain: any[];
        // Check attribures
        if (!signerKey || !signerCert)
            throw new Error('Signer key or certificate is not defined');
        // Cert chain
        if (signerCert instanceof Array) {
            signerCertChain = signerCert;
            signerCert = signerCertChain[0];
        } else
            signerCertChain = [signerCert];
        // Signature algorithm provider
        var provider = signerCert.getProvider() ||
                providers[options.providerName];
        var useKeyIdentifier = options.useKeyIdentifier && signerCert.extensions &&
                signerCert.extensions.subjectKeyIdentifier;
        // Get enclosed data
        dataToSign = this.encapContentInfo.eContent;
        // Prepare signer info structure
        signerInfo = {
            version: useKeyIdentifier ? 2 : 0,
            sid: useKeyIdentifier ? signerCert.extensions.subjectKeyIdentifier : {
                issuer: signerCert.issuer,
                serialNumber: signerCert.serialNumber
            },
            digestAlgorithm: provider.digest,
            signatureAlgorithm: signerCert.subjectPublicKeyInfo.algorithm
        };
        // Set an unsigned attributes
        if (unsignedAttrs)
            signerInfo.unsignedAttrs = unsignedAttrs;
        // For a signed attributes calculate digest
        const subtle: any = (global as any).gostCrypto.subtle;
        if (signedAttrs) {
            if (typeof signedAttrs !== 'object')
                signedAttrs = {};
            const digest = await subtle.digest(signerInfo.digestAlgorithm, dataToSign);
            // Add standard signed attributes
            signedAttrs.contentType = this.encapContentInfo.eContentType;
            signedAttrs.messageDigest = digest;
            signedAttrs.signingTime = new Date();
            signerInfo.signedAttrs = signedAttrs;
            // Now data to sign = attributes
            dataToSign = (asn1.SignedAttributes as any).encode(signerInfo.signedAttrs);
        }

        // Import the private key
        const key = await subtle.importKey('pkcs8', (asn1.PrivateKeyInfo as any).encode(signerKey),
                signerKey.privateKeyAlgorithm, false, ['sign']);

        // Sign data
        var algorithm = expand(signerInfo.signatureAlgorithm, { hash: signerInfo.digestAlgorithm });
        const signatureValue = await subtle.sign(algorithm, key, dataToSign);
        signerInfo.signatureValue = signatureValue;

        // Add digest algorithm
        addUnique(this.digestAlgorithms, signerInfo.digestAlgorithm, function (algorithm1, algorithm2) {
            return algorithm1.id === algorithm2.id;
        });

        // Add signer certificate
        if (options.autoAddCert) {
            if (!this.certificates)
                this.certificates = [];
            for (var i = 0, n = signerCertChain.length; i < n; i++) {
                addUnique(this.certificates, signerCertChain[i], function (cert1, cert2) {
                    return equalNames(cert1.issuer, cert2.issuer) &&
                            equalNumbers(cert1.serialNumber, cert2.serialNumber);
                });
            }
        }

        // Add signer info
        this.signerInfos.push(signerInfo);
    }

    get isDegenerate(): boolean {
        return !(this.signerInfos && this.signerInfos.length > 0);
    }

    async verify(trustPolicy: any, contentInfo?: any): Promise<any> {
        // Append attached
        if (contentInfo)
            this.setEnclosed(contentInfo);
        if (!this.signerInfos || this.signerInfos.length === 0)
            throw new Error('No signatures found');
        // Validate certificate of signers
        const certs = await Promise.all(this.signerInfos.map((signerInfo: any) => {
            var sid = signerInfo.sid, selector = sid instanceof ArrayBuffer ? {
                subjectKeyIdentifier: sid
            } : {
                issuer: sid.issuer,
                serialNumber: sid.serialNumber
            };
            // Signing date
            var date;
            if (signerInfo.signedAttrs && signerInfo.signedAttrs.signingTime)
                date = signerInfo.signedAttrs.signingTime;
            // Use certificate trust policy validation
            return trustPolicy.getValidCertificate(selector,
                    this.certificates, this.crls, date).catch(function () {
                return; // Ignore error
            });
        }));

        // Get encapsulated data
        var verifiers: Promise<any>[] = [];
        var result: any;
        // Verify signatures for each signers
        certs.forEach((signerCert: any) => {
            if (signerCert)
                verifiers.push(this.verifySignature(signerCert).then(function (data) {
                    result = data; // Enough one valid signature
                }, function () {
                    return; // Ignore error
                }));
        });
        if (verifiers.length === 0)
            throw new Error('Valid verification path not found');
        await Promise.all(verifiers);
        if (!result)
            throw Error('Verification path found but no valid signature');
        // Return content
        return result;
    }

    async verifySignature(signerCert: any, contentInfo?: any): Promise<any> {
        // Append attached
        if (contentInfo)
            this.setEnclosed(contentInfo);
        var dataToVerify = this.encapContentInfo && this.encapContentInfo.eContent;
        if (!dataToVerify)
            throw new Error('Detached content is not found');
        // Find signer
        var signerInfo: any;
        for (var i = 0; i < this.signerInfos.length; i++) {
            var sid = this.signerInfos[i].sid;
            if (matchCert(sid, signerCert)) {
                signerInfo = this.signerInfos[i];
                break;
            }
        }
        if (!signerInfo)
            throw new Error('Signature not found for the certificate');
        // Choice data for verification
        var dataDigest: any;
        if (signerInfo.signedAttrs) {
            dataDigest = signerInfo.signedAttrs.messageDigest;
            if (!dataDigest)
                throw new Error('Message digest must present in signed attributes');

            // To exclude implicit [0] need to reassemble signed attributes (auto on CTX object)
            dataToVerify = (signerInfo.signedAttrs as any).encode();
        }
        if (!dataToVerify)
            throw new Error('Data for verification not found');
        // Verify signature
        var algorithm = expand(signerInfo.signatureAlgorithm, { hash: signerInfo.digestAlgorithm });
        const result = await signerCert.verifySignature(dataToVerify, signerInfo.signatureValue, algorithm);
        if (!result)
            throw new Error('Signature not verified');
        // Verify digest
        const subtle: any = (global as any).gostCrypto.subtle;
        if (signerInfo.signedAttrs) {
            const digest = await subtle.digest(signerInfo.digestAlgorithm, this.encapContentInfo.eContent);
            if (digest && !equalBuffers(digest, dataDigest))
                throw new Error('Message digest not verified');
        }
        // Return content
        return createContentInfo({
            contentType: this.encapContentInfo.eContentType,
            content: this.encapContentInfo.eContent
        });
    }
}

export class EncryptedDataContentInfo extends DataContentInfo {
    constructor(contentInfo?: any) {
        super(contentInfo, {
            contentType: 'encryptedData',
            version: 0,
            encryptedContentInfo: {
                contentType: 'data',
                contentEncryptionAlgorithm: providers[options.providerName].encryption
            }
        });
    }

    async encloseContent(contentInfo: any, contentEncryptionKey: any, encryptionAlgorithm?: any): Promise<this> {
        var encryption: any, derivation: any;
        // Check content info
        contentInfo = checkContentInfo(contentInfo);
        if (!contentInfo.content)
            throw new Error('Content for encryption must be specified');

        // Define encryption algorithm
        var type = typeof contentEncryptionKey === 'string' ? 'pbes' : 'encryption';
        if (encryptionAlgorithm) {
            var provider = providers[encryptionAlgorithm];
            encryptionAlgorithm = (provider && provider[type]) || encryptionAlgorithm;
        } else
            encryptionAlgorithm = providers[options.providerName][type];
        
        const subtle: any = (global as any).gostCrypto.subtle;
        let encryptionKey: any;
        // Prepare content encryption key
        if (encryptionAlgorithm.derivation) {
            // Encrypt with password
            derivation = expand(encryptionAlgorithm.derivation);
            encryption = expand(encryptionAlgorithm.encryption);
            derivation.salt = (global as any).gostCrypto.getRandomValues(new Uint8Array(saltSize(encryptionAlgorithm))).buffer;
            
            // Import password for key generation
            const integrityKey = await subtle.importKey('raw', passwordData(derivation, contentEncryptionKey),
                    derivation, false, ['deriveKey', 'deriveBits']);
            
            // Derive IV
            if (derivation.name.indexOf('PFXKDF') >= 0) {
                derivation.diversifier = 2;
                const iv = await subtle.deriveBits(derivation, integrityKey, 64);
                if (iv) encryption.iv = iv;
            }
            // Generate key from password 
            derivation.diversifier = 1;
            encryptionKey = await subtle.deriveKey(derivation, integrityKey, encryption, false, ['encrypt']);
        } else {
            // Base encryption
            encryption = expand(encryptionAlgorithm);
            if (contentEncryptionKey instanceof ArrayBuffer) {
                // Import key
                encryptionKey = await subtle.importKey('raw', contentEncryptionKey, encryption, false, ['encrypt']);
            } else if (contentEncryptionKey.type === 'secret') {
                encryptionKey = contentEncryptionKey;
            } else
                throw new Error('Content encryption key must be raw data or secret key type');
        }

        // Initial vector
        if (!encryption.iv) {
            const seed = new Uint8Array(8);
            (global as any).gostCrypto.getRandomValues(seed);
            encryption.iv = seed.buffer;
        }

        const encryptedContent = await subtle.encrypt(encryption, encryptionKey, contentInfo.content);
        if (encryptionAlgorithm.derivation) {
            delete derivation.diversifier;
            encryptionAlgorithm = expand(encryptionAlgorithm, {
                derivation: derivation,
                encryption: encryption
            });
        } else
            encryptionAlgorithm = encryption;
        // Set enclosed data
        this.encryptedContentInfo = {
            contentType: contentInfo.contentType,
            contentEncryptionAlgorithm: encryptionAlgorithm,
            encryptedContent: encryptedContent
        };
        return this;
    }

    async getEnclosed(decryptionKey: any, contentInfo?: any): Promise<any> {
        var encryption: any, derivation: any, encryptedContent: any;
        // Append attached
        if (contentInfo)
            this.setEnclosed(contentInfo);
        encryptedContent = this.encryptedContentInfo.encryptedContent;
        if (!encryptedContent)
            throw new Error('Encrypted content must be specified');

        encryption = expand(this.encryptedContentInfo.contentEncryptionAlgorithm);
        const subtle: any = (global as any).gostCrypto.subtle;
        let encryptionKey: any;

        if (encryption.derivation) {
            // Decrypt with password
            derivation = expand(encryption.derivation);
            encryption = expand(encryption.encryption);
            // Derive encryption key from password
            const integrityKey = await subtle.importKey('raw', passwordData(derivation, decryptionKey),
                    derivation, false, ['deriveKey', 'deriveBits']);
            // Derive iv for PFX
            if (derivation.name.indexOf('PFXKDF') >= 0) {
                derivation.diversifier = 2;
                const iv = await subtle.deriveBits(derivation, integrityKey, 64);
                if (iv) encryption.iv = iv;
            }
            // Generate key from password 
            derivation.diversifier = 1;
            encryptionKey = await subtle.deriveKey(derivation, integrityKey, encryption, false, ['decrypt']);
        } else {
            // Base encryption. Password should be secret key
            if (decryptionKey instanceof ArrayBuffer) {
                // Import key
                encryptionKey = await subtle.importKey('raw', decryptionKey, encryption, false, ['decrypt']);
            } else if (decryptionKey.type === 'secret') {
                encryptionKey = decryptionKey;
            } else
                throw new Error('Decryption key must be raw data or secret key type');
        }

        // Decrypt key with encryption key
        const decryptedContent = await subtle.decrypt(encryption, encryptionKey, encryptedContent);
        // Create content info object
        return createContentInfo({
            contentType: this.encryptedContentInfo.contentType,
            content: decryptedContent
        });
    }
}

export class EnvelopedDataContentInfo extends DataContentInfo {
    contentEncryptionKey: any;

    constructor(contentInfo?: any) {
        super(contentInfo, {
            contentType: 'envelopedData',
            version: 0,
            recipientInfos: [],
            encryptedContentInfo: {
                contentType: 'data',
                contentEncryptionAlgorithm: providers[options.providerName].encryption
            }
        });
    }

    async encloseContent(contentInfo: any, encryptionAlgorithm?: any): Promise<this> {
        // Check content info
        contentInfo = checkContentInfo(contentInfo);
        if (!contentInfo.content)
            throw new Error('Content for encryption must be specified');
        // Define encryption algorithm
        if (encryptionAlgorithm) {
            var provider = providers[encryptionAlgorithm];
            encryptionAlgorithm = (provider && provider.encryption) || encryptionAlgorithm;
        } else
            encryptionAlgorithm = providers[options.providerName].encryption;
        
        const subtle: any = (global as any).gostCrypto.subtle;
        // Generate key for encryption content
        const encryptionKey = await subtle.generateKey(encryptionAlgorithm, true, ['encrypt']);
        // Encrypt content
        this.contentEncryptionKey = encryptionKey;
        // Initial vector
        if (!encryptionAlgorithm.iv) {
            const seed = new Uint8Array(8);
            (global as any).gostCrypto.getRandomValues(seed);
            encryptionAlgorithm.iv = seed.buffer;
        }
        const encryptedContent = await subtle.encrypt(encryptionAlgorithm, encryptionKey, contentInfo.content);
        this.encryptedContentInfo = {
            contentType: contentInfo.contentType,
            contentEncryptionAlgorithm: encryptionAlgorithm,
            encryptedContent: encryptedContent
        };
        return this;
    }

    async addRecipient(recipientCert: any, keyEncryptionAlgorithm?: any, senderKey?: any, senderCert?: any): Promise<this> {
        var privateKey: any, encryptionProvider: any, derivation: any, wrapping: any;
        // Check for recepient cert
        recipientCert = new (cert.X509 as any)(recipientCert);
        if (keyEncryptionAlgorithm && typeof keyEncryptionAlgorithm !== 'string' &&
                !keyEncryptionAlgorithm.algorithm) {
            // Sender parameters
            senderCert = senderKey;
            senderKey = keyEncryptionAlgorithm;
            keyEncryptionAlgorithm = undefined;
        }
        if (keyEncryptionAlgorithm) {
            encryptionProvider = providers[keyEncryptionAlgorithm];
        } else
            encryptionProvider = recipientCert.getProvider();

        // Check for content encryption key
        if (!this.contentEncryptionKey)
            throw new Error('The content encryption key is not assigned');

        const subtle: any = (global as any).gostCrypto.subtle;
        let key: any;

        if (senderCert) {
            // Sender certificate for agreement protocol
            var senderCertChain;
            if (senderCert instanceof Array) {
                senderCertChain = senderCert;
                senderCert = senderCertChain[0];
            } else
                senderCertChain = [senderCert];

            // Add sender certificate
            if (options.autoAddCert) {
                if (!this.originatorInfo)
                    this.originatorInfo = { certs: [] };
                else if (!this.originatorInfo.certs)
                    this.originatorInfo.certs = [];
                for (var i = 0, n = senderCertChain.length; i < n; i++) {
                    addUnique(this.originatorInfo.certs, senderCertChain[i], function (cert1, cert2) {
                        return equalNames(cert1.issuer, cert2.issuer) &&
                                equalNumbers(cert1.serialNumber, cert2.serialNumber);
                    });
                }
            }
            // Key Agreement
            if (encryptionProvider)
                keyEncryptionAlgorithm = expand(encryptionProvider.agreement);
            else
                encryptionProvider = recipientCert.getProvider();
            // Certificates must have similar curve parameters
            if (recipientCert.subjectPublicKeyInfo.algorithm.namedCurve !==
                    senderCert.subjectPublicKeyInfo.algorithm.namedCurve)
                throw new Error('The sender and the recipient have different public key algorithms');
            // Get private sender key
            key = await subtle.importKey('pkcs8', (senderKey as any).encode(), senderKey.privateKeyAlgorithm,
                    false, ['deriveKey']);
        } else {
            // Key Transport
            if (encryptionProvider)
                keyEncryptionAlgorithm = expand(recipientCert.subjectPublicKeyInfo.algorithm);
            else
                encryptionProvider = recipientCert.getProvider();
            // Generate key pair
            const keyPair = await subtle.generateKey(keyEncryptionAlgorithm, true, ['deriveKey']);
            keyEncryptionAlgorithm['public'] = keyPair.publicKey;
            key = keyPair.privateKey;
        }

        privateKey = key;
        // Get public key from recipient certificate
        const publicKey = await subtle.importKey('spki', recipientCert.subjectPublicKeyInfo.encode(),
                recipientCert.subjectPublicKeyInfo.algorithm, false, ['deriveKey', 'deriveBits']);
        
        // Derivate key encryption key
        const ukmSeed = new Uint8Array(8);
        (global as any).gostCrypto.getRandomValues(ukmSeed);
        keyEncryptionAlgorithm.ukm = ukmSeed.buffer;
        derivation = expand(encryptionProvider.agreement,
                { sBox: keyEncryptionAlgorithm.sBox, ukm: keyEncryptionAlgorithm.ukm, 'public': publicKey });
        wrapping = expand(keyEncryptionAlgorithm.wrapping || encryptionProvider.wrapping,
                { ukm: keyEncryptionAlgorithm.ukm });
        const wrappingKey = await subtle.deriveKey(derivation, privateKey, wrapping, true, ['wrapKey']);
        
        // Wrap content encryption key 
        keyEncryptionAlgorithm.wrapping = wrapping;
        const wrappedKey = await subtle.wrapKey('raw', this.contentEncryptionKey, wrappingKey, wrapping);
        
        // Create recipient info
        var recipientInfo: any;
        var useKeyIdentifier = options.useKeyIdentifier && recipientCert.extensions &&
                recipientCert.extensions.subjectKeyIdentifier,
                rid = useKeyIdentifier ? recipientCert.extensions.subjectKeyIdentifier : {
                    issuer: recipientCert.issuer,
                    serialNumber: recipientCert.serialNumber
                };
        if (senderCert) {
            var spki = senderCert.subjectPublicKeyInfo;
            recipientInfo = {// KeyAgreeRecipientInfo
                version: 3, // always set to 3
                originator: {
                    algorithm: spki.algorithm,
                    publicKey: spki.subjectPublicKey
                },
                ukm: keyEncryptionAlgorithm.ukm,
                keyEncryptionAlgorithm: keyEncryptionAlgorithm,
                recipientEncryptedKeys: [{// use only one recipient in domain
                        rid: rid,
                        encryptedKey: (asn1 as any).GostEncryptedKey(keyEncryptionAlgorithm).encode(wrappedKey)
                    }]
            };
        } else {
            recipientInfo = {
                version: 0, // always set to 0 or 2
                rid: rid,
                keyEncryptionAlgorithm: keyEncryptionAlgorithm,
                encryptedKey: (asn1 as any).GostEncryptedKey(keyEncryptionAlgorithm).encode({
                    algorithm: keyEncryptionAlgorithm,
                    sessionEncryptedKey: wrappedKey
                })
            };
        }
        this.recipientInfos.push(recipientInfo);
        return this;
    }

    async getEnclosed(recipientKey: any, recipientCert: any, contentInfo?: any, originatorCert?: any): Promise<any> {
        var wrappedKey: any, encryptedContent: any, derivation: any, wrapping: any, encryption: any;
        var encryptionProvider = recipientCert.getProvider();
        // Append attached
        if (contentInfo)
            this.setEnclosed(contentInfo);
        encryptedContent = this.encryptedContentInfo.encryptedContent;
        if (!encryptedContent)
            throw new Error('Encrypted content must be specified');

        encryption = this.encryptedContentInfo.contentEncryptionAlgorithm;
        const subtle: any = (global as any).gostCrypto.subtle;
        let publicKey: any;

        // Find receiver
        var found = false;
        for (var i = 0; i < this.recipientInfos.length; i++) {
            var recipientInfo = this.recipientInfos[i],
                    algorithm = expand(recipientInfo.keyEncryptionAlgorithm);
            if (recipientInfo.rid) {
                if (matchCert(recipientInfo.rid, recipientCert)) {
                    // Algorithm and wrapped key
                    var transportKey = (asn1 as any).GostEncryptedKey(algorithm).decode(recipientInfo.encryptedKey).object;
                    wrappedKey = transportKey.sessionEncryptedKey;
                    algorithm = expand(algorithm, transportKey.algorithm);
                    derivation = expand(encryptionProvider.agreement, { ukm: algorithm.ukm, sBox: algorithm.sBox });
                    wrapping = expand(encryptionProvider.wrapping, algorithm.wrapping, { ukm: algorithm.ukm });
                    publicKey = algorithm['public'];
                    found = true;
                    break;
                }
            } else {
                var keys = recipientInfo.recipientEncryptedKeys;
                if (keys) {
                    for (var j = 0; j < keys.length; j++) {
                        if (matchCert(keys[j].rid, recipientCert)) {
                            // Algorithm and wrapped key
                            algorithm = expand(encryptionProvider.agreement, algorithm, { ukm: recipientInfo.ukm });
                            wrappedKey = (asn1 as any).GostEncryptedKey(algorithm).decode(keys[j].encryptedKey).object;
                            derivation = algorithm;
                            wrapping = expand(algorithm.wrapping || encryptionProvider.wrapping, { ukm: recipientInfo.ukm });
                            // Check originator
                            var originator = recipientInfo.originator;
                            if (originator.algorithm) {
                                var spki = new (asn1 as any).SubjectPublicKeyInfo({
                                    algorithm: originator.algorithm,
                                    subjectPublicKey: originator.publicKey
                                });
                                publicKey = await subtle.importKey('spki', spki.encode(), spki.algorithm, false, ['deriveKey', 'deriveBits']);
                            } else if (originatorCert && matchCert(originator, originatorCert))
                                publicKey = await subtle.importKey('spki', originatorCert.subjectPublicKeyInfo.encode(),
                                        originatorCert.subjectPublicKeyInfo.algorithm, false, ['deriveKey', 'deriveBits']);
                            else
                                throw Error('Originator certificate not specified or not valid');
                            found = true;
                            break;
                        }
                    }
                }
            }
            if (found) break;
        }
        if (!found)
            throw new Error('Recipient not found or format not supported');

        derivation['public'] = publicKey;
        // Import private key
        const privateKey = await subtle.importKey('pkcs8', recipientKey.encode(), recipientKey.privateKeyAlgorithm,
                false, ['deriveKey', 'deriveBits']);
        // Derive key
        const unwrappingKey = await subtle.deriveKey(derivation, privateKey, wrapping, true, ['unwrapKey']);
        // Unwrap key
        const encryptionKey = await subtle.unwrapKey('raw', wrappedKey, unwrappingKey,
                wrapping, encryption, false, ['decrypt']);
        // Decrypt content
        const decryptedContent = await subtle.decrypt(encryption, encryptionKey, encryptedContent);
        return createContentInfo({
            contentType: this.encryptedContentInfo.contentType,
            content: decryptedContent
        });
    }
}

export class GostCMS {
    options = options;
    DataContentInfo = DataContentInfo;
    DigestedDataContentInfo = DigestedDataContentInfo;
    SignedDataContentInfo = SignedDataContentInfo;
    EncryptedDataContentInfo = EncryptedDataContentInfo;
    EnvelopedDataContentInfo = EnvelopedDataContentInfo;
}

const options = {
    providerName: 'CP-01',
    autoAddCert: false,
    useKeyIdentifier: false
};
