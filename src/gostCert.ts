/**
 * @file Provides facilities for handling certificates, CRLs, etc.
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

import { GostCoding } from './gostCoding';
import { GostASN1 } from './gostASN1';
import { GostSecurity } from './gostSecurity';
import { GostRandom } from './gostRandom';

const coding = new GostCoding();
const asn1 = new GostASN1();
const security = new GostSecurity();
const random = new GostRandom();

const providers = security.providers;

const options = {
    providerName: 'CP-01',
    subject: { countryName: 'RU', commonName: 'Anonymous' },
    caKeyUsage: ['digitalSignature', 'nonRepudiation', 'keyEncipherment',
        'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign'],
    caExtKeyUsage: ['serverAuth', 'clientAuth', 'codeSigning', 'emailProtection', 'ipsecEndSystem',
        'ipsecTunnel', 'ipsecUser', 'timeStamping', 'OCSPSigning'],
    userKeyUsage: ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement'],
    userExtKeyUsage: ['clientAuth', 'emailProtection'],
    days: 7305
};

function today(n?: number): Date {
    const date = new Date();
    date.setHours(0, 0, 0, 0);
    if (n)
        date.setDate(date.getDate() + n);
    return date;
}

function genSerialNumber(): string {
    const seed = new Uint8Array(4);
    random.getRandomValues(seed);
    seed[0] = seed[0] & 0x7f;
    return coding.Int16.encode(seed);
}

function equalNumbers(s1: any, s2: any): boolean {
    const hex = (s: any) => {
        if (typeof s === 'undefined' || s === '') return '0';
        if (typeof s === 'number') return s.toString(16).toLowerCase();
        return s.toString().replace('0x', '').toLowerCase();
    };
    const h1 = hex(s1), h2 = hex(s2);
    const len = Math.max(h1.length, h2.length);
    const lpad = (s: string, size: number) => (new Array(size + 1).join('0') + s).slice(-size);
    return lpad(h1, len) === lpad(h2, len);
}

function equalNames(name1: any, name2: any): boolean {
    if (!name1 || !name2) return false;
    for (const key in name1)
        if (name1[key] !== name2[key]) return false;
    for (const key in name2)
        if (name1[key] !== name2[key]) return false;
    return true;
}

function equalBuffers(r1: any, r2: any): boolean {
    if (!r1 || !r2) return false;
    const s1 = new Uint8Array(r1), s2 = new Uint8Array(r2);
    if (s1.length !== s2.length) return false;
    for (let i = 0; i < s1.length; i++)
        if (s1[i] !== s2[i]) return false;
    return true;
}

function matchCertificate(cert: any, selector: any): boolean {
    const skid = cert.extensions && cert.extensions.subjectKeyIdentifier;
    return (cert && selector &&
            (!selector.issuer || equalNames(cert.issuer, selector.issuer)) &&
            (!selector.serialNumber || equalNumbers(cert.serialNumber, selector.serialNumber)) &&
            (!selector.subjectKeyIdentifier || equalBuffers(skid, selector.subjectKeyIdentifier)) &&
            (!selector.subject || equalNames(cert.subject, selector.subject)) &&
            (!selector.date || (cert.notBefore.getTime() <= selector.date.getTime() &&
                    cert.notAfter.getTime() > selector.date.getTime())));
}

function authoritySelector(cert: any, extensions: any, date: Date): any {
    const selector: any = { subject: cert.issuer, date: date };
    const akid = extensions && extensions.authorityKeyIdentifier;
    if (akid) {
        selector.subjectKeyIdentifier = akid.keyIdentifier;
        if (akid.authorityCertIssuer && akid.authorityCertIssuer[0] &&
                akid.authorityCertSerialNumber) {
            selector.issuer = akid.authorityCertIssuer[0];
            selector.serialNumber = akid.authorityCertSerialNumber;
        }
    }
    return selector;
}

function selectCertificates(certs: any[], selector: any): any[] {
    return certs.filter(cert => matchCertificate(cert, selector));
}

function matchCRL(crl: any, selector: any): boolean {
    return ((!selector.issuer || equalNames(crl.issuer, selector.issuer)) &&
            (!selector.date || (crl.thisUpdate.getTime() < selector.date.getTime())));
}

function selectCRLs(crls: any[], selector: any): any[] {
    return crls.filter(crl => matchCRL(crl, selector));
}

function keyProvider(algorithm: any): any {
    const id = algorithm.id;
    for (const name in providers) {
        if (providers[name].publicKey.id === id)
            return providers[name];
    }
}

export class X509 extends (asn1.Certificate as any) {
    constructor(cert?: any) {
        try {
            super(cert, true);
        } catch (e) {
            let req: any;
            try {
                req = new (asn1.CertificationRequest as any)(cert, true);
            } catch (err) {}
            req = req || cert || {};
            super({
                version: 2,
                serialNumber: req.serialNumber || genSerialNumber(),
                signature: req.signature || { id: 'noSignature' },
                issuer: req.subject || options.subject,
                notBefore: req.notBefore || today(),
                notAfter: req.notAfter || today(req.days || options.days),
                subject: req.subject || options.subject,
                subjectPublicKeyInfo: req.subjectPublicKeyInfo || {
                    algorithm: { id: 'noSignature' },
                    subjectPublicKey: new ArrayBuffer(0)
                },
                extensions: (req.attributes && (req.attributes.extensionRequest || req.attributes.msCertExtensions)) || req.extensions,
                signatureAlgorithm: { id: 'noSignature' },
                signatureValue: new ArrayBuffer(0)
            });
        }
    }

    async sign(issuerPrivateKey: any, issuerCertificate?: X509): Promise<this> {
        const spki = this.subjectPublicKeyInfo;
        if (!spki || !spki.algorithm || spki.algorithm === 'noSignature')
            throw new Error('Key pair was not generated for the certificate');
        if (!issuerPrivateKey)
            throw new Error('The private key of the issuer is not defined');

        const issuerCert: X509 = issuerCertificate || this;
        const subtle: any = (global as any).gostCrypto.subtle;

        const digest = await subtle.digest('SHA-1', spki.subjectPublicKey);
        const provider = issuerCert.getProvider() || providers[options.providerName];
        if (!this.signature || this.signature.id === 'noSignature')
            this.signature = provider.signature;
        this.signatureAlgorithm = this.signature;
        this.issuer = issuerCert.subject;

        if (!this.extensions) this.extensions = {};
        const exts = this.extensions;
        const ae = issuerCert.extensions;

        if (this === issuerCert) {
            exts.keyUsage = exts.keyUsage || options.caKeyUsage;
            exts.extKeyUsage = exts.extKeyUsage || options.caExtKeyUsage;
            exts.basicConstraints = exts.basicConstraints || { cA: true };
        } else {
            if (!issuerCert.checkUsage('keyCertSign', this.notBefore))
                throw new Error('The issuer\'s certificate is not valid for signing a certificate');
            exts.keyUsage = exts.keyUsage || options.userKeyUsage;
            exts.extKeyUsage = exts.extKeyUsage || options.userExtKeyUsage;
            exts.basicConstraints = exts.basicConstraints || { cA: exts.keyUsage.indexOf('keyCertSign') >= 0 };
            if (exts.basicConstraints.cA) {
                const pathLen = ae && ae.basicConstraints && ae.basicConstraints.pathLenConstraint;
                if (pathLen !== undefined) {
                    if (pathLen > 0) exts.basicConstraints.pathLenConstraint = pathLen - 1;
                    else throw new Error('Path length constraint exceeded');
                }
            }
        }
        exts.subjectKeyIdentifier = digest;
        if (ae && ae.subjectKeyIdentifier)
            exts.authorityKeyIdentifier = {
                keyIdentifier: ae.subjectKeyIdentifier,
                authorityCertIssuer: [issuerCert.issuer],
                authorityCertSerialNumber: issuerCert.serialNumber
            };

        const key = await subtle.importKey('pkcs8', issuerPrivateKey.encode(), issuerPrivateKey.privateKeyAlgorithm, false, ['sign']);
        this.signatureValue = await subtle.sign(this.signatureAlgorithm, key, this.tbsCertificate.encode());
        return this;
    }

    async generate(keyAlgorithm?: any): Promise<any> {
        let provider: any;
        if (typeof keyAlgorithm === 'string') provider = providers[keyAlgorithm];
        else provider = this.getProvider() || providers[options.providerName];
        if (provider) keyAlgorithm = { ...provider.publicKey, privateKey: provider.privateKey };

        const subtle: any = (global as any).gostCrypto.subtle;
        const keyPair = await subtle.generateKey(keyAlgorithm, true, ['sign', 'verify']);
        const spki = await subtle.exportKey('spki', keyPair.publicKey);
        this.subjectPublicKeyInfo = new (asn1.SubjectPublicKeyInfo as any)(spki);
        const pkcs8 = await subtle.exportKey('pkcs8', keyPair.privateKey);
        return new (asn1.PrivateKeyInfo as any)(pkcs8);
    }

    getPublicKey(): Promise<any> {
        const spki = this.subjectPublicKeyInfo;
        const keyUsages = (spki.algorithm.id === 'rsaEncryption') ? ['verify'] : ['verify', 'deriveKey', 'deriveBits'];
        const subtle: any = (global as any).gostCrypto.subtle;
        return subtle.importKey('spki', spki.encode(), spki.algorithm, false, keyUsages);
    }

    getProvider(): any {
        return keyProvider(this.subjectPublicKeyInfo.algorithm);
    }

    async verify(issuerCertificate?: X509, issuerCRL?: CRL, date?: Date): Promise<this> {
        const dateVal = date || today();
        if (this.notBefore.getTime() > dateVal.getTime() || this.notAfter.getTime() <= dateVal.getTime())
            throw new Error('The certificate has not yet started or expired');

        const exts = this.extensions;
        for (const name in exts) {
            if (exts[name].critical && ['authorityKeyIdentifier', 'subjectKeyIdentifier', 'keyUsage', 'certificatePolicies', 'policyMappings', 'basicConstraints', 'nameConstraints', 'policyConstraints', 'extKeyUsage'].indexOf(name) < 0)
                throw new Error('The critical extension \'' + name + '\' is unrecognized');
        }

        const selector = authoritySelector(this, exts, this.notBefore);
        let issuerCert = issuerCertificate;
        if (!issuerCert && matchCertificate(this, selector)) issuerCert = this;

        if (issuerCert) {
            if (!matchCertificate(issuerCert, selector) || !issuerCert.checkUsage('keyCertSign', this.notBefore))
                throw new Error('The issuer\'s certificate is not valid');
            const result = await issuerCert.verifySignature(this.tbsCertificate.encode(), this.signatureValue, this.signatureAlgorithm);
            if (!result) throw new Error('The certificate has invalid signature');
        }

        if (issuerCRL) {
            if (!matchCRL(issuerCRL, { issuer: this.issuer, date: dateVal }))
                throw new Error('The issuer\'s CRL is not valid');
            if (issuerCRL.isRevoked(this.serialNumber))
                throw new Error('The certificate is revoked');
        }
        return this;
    }

    async verifySignature(data: ArrayBuffer, signature: ArrayBuffer, algorithm: any): Promise<boolean> {
        const publicKey = await this.getPublicKey();
        const subtle: any = (global as any).gostCrypto.subtle;
        return await subtle.verify(algorithm, publicKey, signature, data);
    }

    checkUsage(operation: string, date?: Date): boolean {
        const dateVal = date || today();
        const exts = this.extensions;
        return (this.notBefore.getTime() <= dateVal.getTime() && this.notAfter.getTime() > dateVal.getTime()) &&
                (!exts || !((['keyCertSign', 'cRLSign'].indexOf(operation) > 0 && exts.basicConstraints && !exts.basicConstraints.cA) ||
                        ((exts.keyUsage && exts.keyUsage.indexOf(operation) < 0) && (exts.extKeyUsage && exts.extKeyUsage.indexOf(operation) < 0))));
    }
}

export class CRL extends (asn1.CertificateList as any) {
    constructor(crl?: any) {
        super(crl);
        if (!this.version) this.version = 1;
        if (!this.revokedCertificates) this.revokedCertificates = [];
        if (!this.thisUpdate) this.thisUpdate = today();
    }

    async sign(issuerPrivateKey: any, issuerCertificate: X509): Promise<this> {
        if (!issuerPrivateKey) throw new Error('The private key of the issuer is not defined');
        if (!issuerCertificate) throw new Error('The issuer\'s certificate is not defined');
        if (!this.issuer) this.issuer = issuerCertificate.issuer;
        else if (!equalNames(this.issuer, issuerCertificate.issuer))
            throw new Error('The CRL prototype and authority certificate have different issuers');
        if (!issuerCertificate.checkUsage('cRLSign', this.thisUpdate))
            throw new Error('The issuer\'s certificate is not valid for signing a CRL');

        const provider = issuerCertificate.getProvider() || providers[options.providerName];
        if (!this.signature) this.signature = provider.signature;
        this.signatureAlgorithm = this.signature;
        this.issuer = issuerCertificate.subject;

        if (!this.crlExtensions) this.crlExtensions = {};
        const exts = this.crlExtensions;
        const ae = issuerCertificate.extensions;
        if (ae && ae.subjectKeyIdentifier)
            exts.authorityKeyIdentifier = {
                keyIdentifier: ae.subjectKeyIdentifier,
                authorityCertIssuer: [issuerCertificate.issuer],
                authorityCertSerialNumber: issuerCertificate.serialNumber
            };
        exts.cRLNumber = exts.cRLNumber || 0;

        const subtle: any = (global as any).gostCrypto.subtle;
        const key = await subtle.importKey('pkcs8', issuerPrivateKey.encode(), issuerPrivateKey.privateKeyAlgorithm, false, ['sign']);
        this.signatureValue = await subtle.sign(this.signatureAlgorithm, key, this.tbsCertList.encode());
        return this;
    }

    async verify(issuerCertificate?: X509, date?: Date): Promise<this> {
        const dateVal = date || today();
        if (this.thisUpdate.getTime() > dateVal.getTime())
            throw new Error('The CRL has not yet started');
        if (issuerCertificate) {
            if (!matchCertificate(issuerCertificate, authoritySelector(this, this.crlExtensions, this.thisUpdate)) ||
                    !issuerCertificate.checkUsage('cRLSign', this.thisUpdate))
                throw new Error('The issuer\'s certificate is not valid');
            if (!this.signatureValue || !this.signatureAlgorithm)
                throw new Error('The CRL has no signature');
            const result = await issuerCertificate.verifySignature(this.tbsCertList.encode(), this.signatureValue, this.signatureAlgorithm);
            if (!result) throw new Error('The CRL has invalid signature');
        }
        return this;
    }

    isRevoked(serialNumber: any, date?: Date): boolean {
        const dateVal = date || today();
        return this.revokedCertificates.some((rc: any) =>
            dateVal.getTime() >= rc.revocationDate.getTime() && equalNumbers(rc.userCertificate, serialNumber)
        );
    }
}

export class Request extends (asn1.CertificationRequest as any) {
    constructor(req?: any) {
        try {
            super(req, true);
        } catch (e) {
            const r = req || {};
            super({
                version: 0,
                subject: r.subject || options.subject,
                subjectPublicKeyInfo: r.subjectPublicKeyInfo || {
                    algorithm: { id: 'noSignature' },
                    subjectPublicKey: new ArrayBuffer(0)
                },
                attributes: r.attributes || {
                    extensionRequest: {
                        keyUsage: options.userKeyUsage,
                        extKeyUsage: options.userExtKeyUsage
                    }
                },
                signatureAlgorithm: { id: 'noSignature' },
                signatureValue: new ArrayBuffer(0)
            });
        }
    }

    async generate(keyAlgorithm?: any): Promise<any> {
        let provider: any;
        if (typeof keyAlgorithm === 'string') provider = providers[keyAlgorithm];
        else provider = this.getProvider() || providers[options.providerName];
        if (provider) keyAlgorithm = { ...provider.publicKey, privateKey: provider.privateKey };

        const subtle: any = (global as any).gostCrypto.subtle;
        const keyPair = await subtle.generateKey(keyAlgorithm, true, ['sign', 'verify']);
        const spki = await subtle.exportKey('spki', keyPair.publicKey);
        this.subjectPublicKeyInfo = new (asn1.SubjectPublicKeyInfo as any)(spki);
        const pkcs8 = await subtle.exportKey('pkcs8', keyPair.privateKey);
        const privateKey = new (asn1.PrivateKeyInfo as any)(pkcs8);
        await this.sign(privateKey);
        return privateKey;
    }

    getProvider(): any {
        return keyProvider(this.subjectPublicKeyInfo.algorithm);
    }

    async sign(privateKey: any): Promise<this> {
        const spki = this.subjectPublicKeyInfo;
        if (!spki || !spki.algorithm || spki.algorithm === 'noSignature')
            throw new Error('Key pair was not generated for the certificate');
        if (!privateKey) throw new Error('The private key is not defined');

        const subtle: any = (global as any).gostCrypto.subtle;
        const provider = keyProvider(spki.algorithm) || providers[options.providerName];
        this.signatureAlgorithm = provider.signature;
        const key = await subtle.importKey('pkcs8', privateKey.encode(), privateKey.privateKeyAlgorithm, false, ['sign']);
        this.signatureValue = await subtle.sign(this.signatureAlgorithm, key, this.requestInfo.encode());
        return this;
    }

    async verify(): Promise<this> {
        const spki = this.subjectPublicKeyInfo;
        const subtle: any = (global as any).gostCrypto.subtle;
        const publicKey = await subtle.importKey('spki', spki.encode(), spki.algorithm, false, ['verify']);
        const result = await subtle.verify(this.signatureAlgorithm, publicKey, this.signatureValue, this.requestInfo.encode());
        if (!result) throw new Error('The certification request has invalid signature');
        return this;
    }
}

export class CertStore {
    certificates: any[];
    crls: any[];
    constructor(certificates?: any[], crls?: any[]) {
        this.certificates = certificates || [];
        this.crls = crls || [];
    }

    getCertificates(selector: any): any[] {
        return selectCertificates(this.certificates, selector);
    }

    getCRLs(selector: any): any[] {
        return selectCRLs(this.crls, selector);
    }

    load(store: any): this {
        const info = new (asn1.ContentInfo as any)(store);
        const certs = info.certificates || [];
        const crls = info.crls || [];
        certs.forEach((c: any) => this.certificates.push(new X509(c)));
        crls.forEach((c: any) => this.crls.push(new CRL(c)));
        return this;
    }

    store(): any {
        return new (asn1.ContentInfo as any)({
            contentType: 'signedData',
            version: 0,
            digestAlgorithms: [],
            encapContentInfo: { contentType: 'data' },
            certificates: this.certificates,
            crls: this.crls,
            signerInfos: []
        });
    }
}

export class CertPath {
    certStore: CertStore;
    constructor(certStore: CertStore) {
        this.certStore = certStore;
    }

    async build(certificate: any, date?: Date): Promise<X509[]> {
        const dateVal = date || today();
        let current: any = new X509(certificate);
        const certPath: X509[] = [];
        let success = false;
        const verifiers: Promise<any>[] = [];

        while (current) {
            let foundCRLs: any[] = [];
            let founds: any[] = [];
            certPath.push(current);
            if (!success) {
                foundCRLs = this.certStore.getCRLs({ issuer: current.issuer, date: dateVal });
                const selector = authoritySelector(current, current.extensions, current.notBefore);
                if (!matchCertificate(current, selector))
                    founds = this.certStore.getCertificates(selector);
                else
                    success = true;
            }
            const next = founds.length > 0 ? new X509(founds[0]) : undefined;
            const crl = foundCRLs.length > 0 ? new CRL(foundCRLs[0]) : undefined;
            if (crl) verifiers.push(crl.verify(next, dateVal));
            verifiers.push(current.verify(next, crl, dateVal));
            current = next;
        }

        if (!success) throw new Error('Root certificate is not found');
        const results = await Promise.all(verifiers);
        if (results.some(r => !r)) throw new Error('Certification path is not validated');
        return certPath;
    }
}

export class CertificateTrustPolicy {
    async getValidCertificate(_selector: any, _certificates?: any[], _crls?: any[], _date?: Date): Promise<any> {}
}

export class TrustedCAPolicy extends CertificateTrustPolicy {
    trustedCACerts: any[];
    requireCRL: boolean;
    requireCA: boolean;
    constructor(trustedCACerts?: any[], requireCRL?: boolean, requireCA?: boolean) {
        super();
        this.trustedCACerts = trustedCACerts || [];
        this.requireCRL = requireCRL || false;
        this.requireCA = requireCA !== undefined ? requireCA : true;
    }

    async getValidCertificate(selector: any, certificates?: any[], crls?: any[], date?: Date): Promise<any> {
        const dateVal = date || today();
        const certsInTrusted = selectCertificates(this.trustedCACerts, selector);
        if (certsInTrusted.length > 0) return new X509(certsInTrusted[0]);

        const certs = selectCertificates(certificates || [], selector);
        if (certs.length === 0) return;

        let current: any = new X509(certs[0]);
        let success = false;
        const verifiers: Promise<any>[] = [];
        const certPath: X509[] = [];

        while (current) {
            let foundCRLs: any[] = [];
            let founds: any[] = [];
            certPath.push(current);
            if (!success) {
                foundCRLs = selectCRLs(crls || [], { issuer: current.issuer, date: dateVal });
                if (foundCRLs.length === 0 && this.requireCRL) return;
                const authSel = authoritySelector(current, current.extensions, current.notBefore);
                founds = selectCertificates(this.trustedCACerts, authSel);
                if (founds.length === 0) {
                    if (!matchCertificate(current, authSel)) {
                        founds = selectCertificates(certificates || [], authSel);
                        if (founds.length > 0) {
                            const exts = founds[0].extensions;
                            if (this.requireCA) {
                                if (!exts || !exts.basicConstraints || !exts.basicConstraints.cA) return;
                                if (exts.basicConstraints.pathLenConstraint !== undefined && exts.basicConstraints.pathLenConstraint < certPath.length - 1) return;
                            }
                        } else return;
                    }
                } else success = true;
            }
            const next = founds.length > 0 ? new X509(founds[0]) : undefined;
            const crl = foundCRLs.length > 0 ? new CRL(foundCRLs[0]) : undefined;
            if (crl) verifiers.push(crl.verify(next, dateVal));
            verifiers.push(current.verify(next, crl, dateVal));
            current = next;
        }

        if (!success) throw new Error('Trusted root certificate is not found');
        const results = await Promise.all(verifiers);
        if (results.some(r => !r)) throw new Error('Certification path is not validated');
        return certPath[0];
    }
}

export class GostCert {
    options = options;
    X509 = X509;
    CRL = CRL;
    Request = Request;
    CertStore = CertStore;
    CertPath = CertPath;
    CertificateTrustPolicy = CertificateTrustPolicy;
    TrustedCAPolicy = TrustedCAPolicy;
}
