/**
 * @file Implementation Web Crypto interfaces for GOST algorithms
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

import { GostRandom } from './gostRandom';
import { gostEngine } from './gostEngine';

const root: any = typeof self !== 'undefined' ? self : (typeof global !== 'undefined' ? global : window);
const rootCrypto = root.crypto || root.msCrypto;

const SyntaxError = root.SyntaxError || Error;
const DataError = root.DataError || Error;
const NotSupportedError = root.NotSupportedError || Error;
const OperationError = root.OperationError || Error;
const InvalidStateError = root.InvalidAccessError || Error;
const InvalidAccessError = root.InvalidAccessError || Error;

// Normalize algorithm
function normalize(algorithm: any, method?: string): any {
    if (typeof algorithm === 'string' || algorithm instanceof String)
        algorithm = { name: algorithm };
    let name = algorithm.name;
    if (!name)
        throw new SyntaxError('Algorithm name not defined');
    // Extract algorithm modes from name
    let modes = name.split('/'), modes2 = modes[0].split('-').concat(modes.slice(1));
    // Normalize the name with default modes
    let na: any = {};
    name = modes2[0].replace(/[\.\s]/g, '');
    modes = modes2.slice(1);
    if (name.indexOf('28147') >= 0) {
        na = {
            name: 'GOST 28147',
            version: 1989,
            mode: (algorithm.mode || (// ES, MAC, KW
                    (method === 'sign' || method === 'verify') ? 'MAC' :
                    (method === 'wrapKey' || method === 'unwrapKey') ? 'KW' : 'ES')).toUpperCase(),
            length: algorithm.length || 64
        };
    } else if (name.indexOf('3412') >= 0) {
        na = {
            name: 'GOST R 34.12',
            version: 2015,
            mode: (algorithm.mode || (// ES, MAC, KW
                    (method === 'sign' || method === 'verify') ? 'MAC' :
                    (method === 'wrapKey' || method === 'unwrapKey') ? 'KW' : 'ES')).toUpperCase(),
            length: algorithm.length || 64 // 128
        };
    } else if (name.indexOf('3411') >= 0) {
        na = {
            name: 'GOST R 34.11',
            version: 2012, // 1994
            mode: (algorithm.mode || (// HASH, KDF, HMAC, PBKDF2, PFXKDF, CPKDF
                    (method === 'deriveKey' || method === 'deriveBits') ? 'KDF' :
                    (method === 'sign' || method === 'verify') ? 'HMAC' : 'HASH')).toUpperCase(),
            length: algorithm.length || 256 // 512
        };
    } else if (name.indexOf('3410') >= 0) {
        na = {
            name: 'GOST R 34.10',
            version: 2012, // 1994, 2001
            mode: (algorithm.mode || (// SIGN, DH, MASK
                    (method === 'deriveKey' || method === 'deriveBits') ? 'DH' : 'SIGN')).toUpperCase(),
            length: algorithm.length || 256 // 512
        };
    } else if (name.indexOf('SHA') >= 0) {
        na = {
            name: 'SHA',
            version: (algorithm.length || 160) === 160 ? 1 : 2, // 1, 2
            mode: (algorithm.mode || (// HASH, KDF, HMAC, PBKDF2, PFXKDF
                    (method === 'deriveKey' || method === 'deriveBits') ? 'KDF' :
                    (method === 'sign' || method === 'verify') ? 'HMAC' : 'HASH')).toUpperCase(),
            length: algorithm.length || 160
        };
    } else if (name.indexOf('RC2') >= 0) {
        na = {
            name: 'RC2',
            version: 1,
            mode: (algorithm.mode || (// ES, MAC, KW
                    (method === 'sign' || method === 'verify') ? 'MAC' :
                    (method === 'wrapKey' || method === 'unwrapKey') ? 'KW' : 'ES')).toUpperCase(),
            length: algorithm.length || 32 // 1 - 1024
        };
    } else if (name.indexOf('PBKDF2') >= 0) {
        na = normalize(algorithm.hash, 'digest');
        na.mode = 'PBKDF2';
    } else if (name.indexOf('PFXKDF') >= 0) {
        na = normalize(algorithm.hash, 'digest');
        na.mode = 'PFXKDF';
    } else if (name.indexOf('CPKDF') >= 0) {
        na = normalize(algorithm.hash, 'digest');
        na.mode = 'CPKDF';
    } else if (name.indexOf('HMAC') >= 0) {
        na = normalize(algorithm.hash, 'digest');
        na.mode = 'HMAC';
    } else
        throw new NotSupportedError('Algorithm not supported');

    // Compile modes
    modes.forEach(function (mode: string) {
        mode = mode.toUpperCase();
        if (/^[0-9]+$/.test(mode)) {
            if ((['8', '16', '32'].indexOf(mode) >= 0) || (na.length === '128' && mode === '64')) { // Shift bits
                if (na.mode === 'ES')
                    na.shiftBits = parseInt(mode);
                else if (na.mode === 'MAC')
                    na.macLength = parseInt(mode);
                else
                    throw new NotSupportedError('Algorithm ' + na.name + ' mode ' + mode + ' not supported');
            } else if (['89', '94', '01', '12', '15', '1989', '1994', '2001', '2012', '2015'].indexOf(mode) >= 0) { // GOST Year
                var version = parseInt(mode);
                version = version < 1900 ? (version < 80 ? 2000 + version : 1900 + version) : version;
                na.version = version;
            } else if (['1'].indexOf(mode) >= 0 && na.name === 'SHA') { // SHA-1
                na.version = 1;
                na.length = 160;
            } else if (['256', '384', '512'].indexOf(mode) >= 0 && na.name === 'SHA') { // SHA-2
                na.version = 2;
                na.length = parseInt(mode);
            } else if (['40', '128'].indexOf(mode) >= 0 && na.name === 'RC2') { // RC2
                na.version = 1;
                na.length = parseInt(mode); // key size
            } else if (['64', '128', '256', '512'].indexOf(mode) >= 0) // block size
                na.length = parseInt(mode);
            else if (['1000', '2000'].indexOf(mode) >= 0) // Iterations
                na.iterations = parseInt(mode);
            // Named Paramsets
        } else if (['E-TEST', 'E-A', 'E-B', 'E-C', 'E-D', 'E-SC', 'E-Z', 'D-TEST', 'D-A', 'D-SC'].indexOf(mode) >= 0) {
            na.sBox = mode;
        } else if (['S-TEST', 'S-A', 'S-B', 'S-C', 'S-D', 'X-A', 'X-B', 'X-C'].indexOf(mode) >= 0) {
            na.namedParam = mode;
        } else if (['S-256-TEST', 'S-256-A', 'S-256-B', 'S-256-C', 'P-256', 'T-512-TEST', 'T-512-A',
            'T-512-B', 'X-256-A', 'X-256-B', 'T-256-TEST', 'T-256-A', 'T-256-B', 'S-256-B', 'T-256-C', 'S-256-C'].indexOf(mode) >= 0) {
            na.namedCurve = mode;
        } else if (['SC', 'CP', 'VN'].indexOf(mode) >= 0) {
            na.procreator = mode;

            // Encription GOST 28147 or GOST R 34.12
        } else if (na.name === 'GOST 28147' || na.name === 'GOST R 34.12' || na.name === 'RC2') {
            if (['ES', 'MAC', 'KW', 'MASK'].indexOf(mode) >= 0) {
                na.mode = mode;
            } else if (['ECB', 'CFB', 'OFB', 'CTR', 'CBC'].indexOf(mode) >= 0) {
                na.mode = 'ES';
                na.block = mode;
            } else if (['CPKW', 'NOKW', 'SCKW'].indexOf(mode) >= 0) {
                na.mode = 'KW';
                na.keyWrapping = mode.replace('KW', '');
            } else if (['ZEROPADDING', 'PKCS5PADDING', 'NOPADDING', 'RANDOMPADDING', 'BITPADDING'].indexOf(mode) >= 0) {
                na.padding = mode.replace('PADDING', '');
            } else if (['NOKM', 'CPKM'].indexOf(mode) >= 0) {
                na.keyMeshing = mode.replace('KM', '');
            } else
                throw new NotSupportedError('Algorithm ' + na.name + ' mode ' + mode + ' not supported');

            // Digesting GOST 34.11
        } else if (na.name === 'GOST R 34.11' || na.name === 'SHA') {
            if (['HASH', 'KDF', 'HMAC', 'PBKDF2', 'PFXKDF', 'CPKDF'].indexOf(mode) >= 0)
                na.mode = mode;
            else
                throw new NotSupportedError('Algorithm ' + na.name + ' mode ' + mode + ' not supported');

            // Signing GOST 34.10
        } else if (na.name === 'GOST R 34.10') {
            var hash = mode.replace(/[\.\s]/g, '');
            if (hash.indexOf('GOST') >= 0 && hash.indexOf('3411') >= 0)
                na.hash = mode;
            else if (['SIGN', 'DH', 'MASK'].indexOf(mode) >= 0)
                na.mode = mode;
            else
                throw new NotSupportedError('Algorithm ' + na.name + ' mode ' + mode + ' not supported');
        }
    });

    // Procreator
    na.procreator = algorithm.procreator || na.procreator || 'CP';

    // Key size
    switch (na.name) {
        case 'GOST R 34.10':
            na.keySize = na.length / (na.version === 1994 ? 4 : 8);
            break;
        case 'GOST R 34.11':
            na.keySize = 32;
            break;
        case 'GOST 28147':
        case 'GOST R 34.12':
            na.keySize = 32;
            break;
        case 'RC2':
            na.keySize = Math.ceil(na.length / 8);
            break;
        case 'SHA':
            na.keySize = na.length / 8;
            break;
    }

    // Encrypt additional modes 
    if (na.mode === 'ES') {
        if (algorithm.block)
            na.block = algorithm.block; // ECB, CFB, OFB, CTR, CBC
        if (na.block)
            na.block = na.block.toUpperCase();
        if (algorithm.padding)
            na.padding = algorithm.padding; // NO, ZERO, PKCS5, RANDOM, BIT
        if (na.padding)
            na.padding = na.padding.toUpperCase();
        if (algorithm.shiftBits)
            na.shiftBits = algorithm.shiftBits; // 8, 16, 32, 64
        if (algorithm.keyMeshing)
            na.keyMeshing = algorithm.keyMeshing; // NO, CP
        if (na.keyMeshing)
            na.keyMeshing = na.keyMeshing.toUpperCase();
        // Default values
        if (method !== 'importKey' && method !== 'generateKey') {
            na.block = na.block || 'ECB';
            na.padding = na.padding || (na.block === 'CBC' || na.block === 'ECB' ? 'ZERO' : 'NO');
            if (na.block === 'CFB' || na.block === 'OFB')
                na.shiftBits = na.shiftBits || na.length;
            na.keyMeshing = na.keyMeshing || 'NO';
        }
    }
    if (na.mode === 'KW') {
        if (algorithm.keyWrapping)
            na.keyWrapping = algorithm.keyWrapping; // NO, CP, SC
        if (na.keyWrapping)
            na.keyWrapping = na.keyWrapping.toUpperCase();
        if (method !== 'importKey' && method !== 'generateKey')
            na.keyWrapping = na.keyWrapping || 'NO';
    }

    // Paramsets
    ['sBox', 'namedParam', 'namedCurve', 'curve', 'param', 'modulusLength'].forEach(function (name: string) {
        algorithm[name] && (na[name] = algorithm[name]);
    });
    // Default values
    if (method !== 'importKey' && method !== 'generateKey') {
        if (na.name === 'GOST 28147') {
            na.sBox = na.sBox || (na.procreator === 'SC' ? 'E-SC' : 'E-A'); // 'E-A', 'E-B', 'E-C', 'E-D', 'E-SC'
        } else if (na.name === 'GOST R 34.12' && na.length === 64) {
            na.sBox = 'E-Z';
        } else if (na.name === 'GOST R 34.11' && na.version === 1994) {
            na.sBox = na.sBox || (na.procreator === 'SC' ? 'D-SC' : 'D-A'); // 'D-SC'
        } else if (na.name === 'GOST R 34.10' && na.version === 1994) {
            na.namedParam = na.namedParam || (na.mode === 'DH' ? 'X-A' : 'S-A'); // 'S-B', 'S-C', 'S-D', 'X-B', 'X-C'
        } else if (na.name === 'GOST R 34.10' && na.version === 2001) {
            na.namedCurve = na.namedCurve || (na.length === 256 ?
                    na.procreator === 'SC' ? 'P-256' : (na.mode === 'DH' ? 'X-256-A' : 'S-256-A') : // 'S-256-B', 'S-256-C', 'X-256-B', 'T-256-A', 'T-256-B', 'T-256-C', 'P-256'
                    na.mode === 'T-512-A'); // 'T-512-B', 'T-512-C'
        } else if (na.name === 'GOST R 34.10' && na.version === 2012) {
            na.namedCurve = na.namedCurve || (na.length === 256 ?
                    na.procreator === 'SC' ? 'P-256' : (na.mode === 'DH' ? 'X-256-A' : 'S-256-A') : // 'S-256-B', 'S-256-C', 'X-256-B', 'T-256-A', 'T-256-B', 'T-256-C', 'P-256'
                    na.mode === 'T-512-A'); // 'T-512-B', 'T-512-C'
        }
    }

    // Vectors
    switch (na.mode) {
        case 'DH':
            algorithm.ukm && (na.ukm = algorithm.ukm);
            algorithm['public'] && (na['public'] = algorithm['public']);
            break;
        case 'SIGN':
        case 'KW':
            algorithm.ukm && (na.ukm = algorithm.ukm);
            break;
        case 'ES':
        case 'MAC':
            algorithm.iv && (na.iv = algorithm.iv);
            break;
        case 'KDF':
            algorithm.label && (na.label = algorithm.label);
            algorithm.contex && (na.context = algorithm.contex);
            break;
        case 'PBKDF2':
            algorithm.salt && (na.salt = algorithm.salt);
            algorithm.iterations && (na.iterations = algorithm.iterations);
            algorithm.diversifier && (na.diversifier = algorithm.diversifier);
            break;
        case 'PFXKDF':
            algorithm.salt && (na.salt = algorithm.salt);
            algorithm.iterations && (na.iterations = algorithm.iterations);
            algorithm.diversifier && (na.diversifier = algorithm.diversifier);
            break;
        case 'CPKDF':
            algorithm.salt && (na.salt = algorithm.salt);
            algorithm.iterations && (na.iterations = algorithm.iterations);
            break;
    }

    // Verification method and modes
    if (method && (
            ((na.mode !== 'ES' && na.mode !== 'SIGN' && na.mode !== 'MAC' &&
                    na.mode !== 'HMAC' && na.mode !== 'KW' && na.mode !== 'DH'
                    && na.mode !== 'MASK') &&
                    (method === 'generateKey')) ||
            ((na.mode !== 'ES') &&
                    (method === 'encrypt' || method === 'decrypt')) ||
            ((na.mode !== 'SIGN' && na.mode !== 'MAC' && na.mode !== 'HMAC') &&
                    (method === 'sign' || method === 'verify')) ||
            ((na.mode !== 'HASH') &&
                    (method === 'digest')) ||
            ((na.mode !== 'KW' && na.mode !== 'MASK') &&
                    (method === 'wrapKey' || method === 'unwrapKey')) ||
            ((na.mode !== 'DH' && na.mode !== 'PBKDF2' && na.mode !== 'PFXKDF' &&
                    na.mode !== 'CPKDF' && na.mode !== 'KDF') &&
                    (method === 'deriveKey' || method === 'deriveBits'))))
        throw new NotSupportedError('Algorithm mode ' + na.mode + ' not valid for method ' + method);

    // Normalize hash algorithm
    algorithm.hash && (na.hash = algorithm.hash);
    if (na.hash) {
        if ((typeof na.hash === 'string' || na.hash instanceof String)
                && na.procreator)
            na.hash = na.hash + '/' + na.procreator;
        na.hash = normalize(na.hash, 'digest');
    }

    // Algorithm object identirifer
    algorithm.id && (na.id = algorithm.id);

    return na;
}

// Check for possibility use native crypto.subtle
function checkNative(algorithm: any): boolean {
    if (!rootCrypto || !rootCrypto.subtle || !algorithm)
        return false;
    // Prepare name
    var name = (typeof algorithm === 'string' || algorithm instanceof String) ?
            algorithm as string : algorithm.name;
    if (!name)
        return false;
    name = name.toUpperCase();
    // Digest algorithm for key derivation
    if ((name.indexOf('KDF') >= 0 || name.indexOf('HMAC') >= 0) && algorithm.hash)
        return checkNative(algorithm.hash);
    // True if no supported names
    return name.indexOf('GOST') === -1 &&
            name.indexOf('SHA-1') === -1 &&
            name.indexOf('RC2') === -1 &&
            name.indexOf('?DES') === -1;
}

// Check key parameter
function checkKey(key: any, method?: string): void {
    if (!key.algorithm)
        throw new SyntaxError('Key algorithm not defined');

    if (!key.algorithm.name)
        throw new SyntaxError('Key algorithm name not defined');

    var name = key.algorithm.name,
            gostCipher = name === 'GOST 28147' || name === 'GOST R 34.12' || name === 'RC2',
            gostDigest = name === 'GOST R 34.11' || name === 'SHA',
            gostSign = name === 'GOST R 34.10';

    if (!gostCipher && !gostSign && !gostDigest)
        throw new NotSupportedError('Key algorithm ' + name + ' is unsupproted');

    if (!key.type)
        throw new SyntaxError('Key type not defined');

    if (((gostCipher || gostDigest) && key.type !== 'secret') ||
            (gostSign && !(key.type === 'public' || key.type === 'private')))
        throw new DataError('Key type ' + key.type + ' is not valid for algorithm ' + name);

    if (!key.usages || !key.usages.indexOf)
        throw new SyntaxError('Key usages not defined');

    for (var i = 0, n = key.usages.length; i < n; i++) {
        var md = key.usages[i];
        if (((md === 'encrypt' || md === 'decrypt') && key.type !== 'secret') ||
                (md === 'sign' && key.type === 'public') ||
                (md === 'verify' && key.type === 'private'))
            throw new InvalidStateError('Key type ' + key.type + ' is not valid for ' + md);
    }

    if (method)
        if (key.usages.indexOf(method) === -1)
            throw new InvalidAccessError('Key usages is not contain method ' + method);

    if (!key.buffer)
        throw new SyntaxError('Key buffer is not defined');

    var size = key.buffer.byteLength * 8, keySize = 8 * key.algorithm.keySize;
    if ((key.type === 'secret' && size !== (keySize || 256) &&
            (key.usages.indexOf('encrypt') >= 0 || key.usages.indexOf('decrypt') >= 0)) ||
            (key.type === 'private' && !(size === 256 || size === 512)) ||
            (key.type === 'public' && !(size === 512 || size === 1024)))
        throw new SyntaxError('Key buffer has wrong size ' + size + ' bit');
}

// Extract key and enrich cipher algorithm
function extractKey(method: string | null, algorithm: any, key: any): ArrayBuffer {
    checkKey(key, method || undefined);
    if (algorithm) {
        var params: string[] | undefined;
        switch (algorithm.mode) {
            case 'ES':
                params = ['sBox', 'keyMeshing', 'padding', 'block'];
                break;
            case 'SIGN':
                params = ['namedCurve', 'namedParam', 'sBox', 'curve', 'param', 'modulusLength'];
                break;
            case 'MAC':
                params = ['sBox'];
                break;
            case 'KW':
                params = ['keyWrapping', 'ukm'];
                break;
            case 'DH':
                params = ['namedCurve', 'namedParam', 'sBox', 'ukm', 'curve', 'param', 'modulusLength'];
                break;
            case 'KDF':
                params = ['context', 'label'];
                break;
            case 'PBKDF2':
                params = ['sBox', 'iterations', 'salt'];
                break;
            case 'PFXKDF':
                params = ['sBox', 'iterations', 'salt', 'diversifier'];
                break;
            case 'CPKDF':
                params = ['sBox', 'salt'];
                break;
        }
        if (params)
            params.forEach(function (name: string) {
                key.algorithm[name] && (algorithm[name] = key.algorithm[name]);
            });
    }
    return key.buffer;
}

// Make key definition
function convertKey(algorithm: any, extractable: boolean, keyUsages: string[], keyData: ArrayBuffer, keyType?: string): any {
    var key = {
        type: keyType || (algorithm.name === 'GOST R 34.10' ? 'private' : 'secret'),
        extractable: extractable || false,
        algorithm: algorithm,
        usages: keyUsages || [],
        buffer: keyData
    };
    checkKey(key);
    return key;
}

function convertKeyPair(publicAlgorithm: any, privateAlgorithm: any, extractable: boolean, keyUsages: string[], publicBuffer: ArrayBuffer, privateBuffer: ArrayBuffer): any {

    if (!keyUsages || !keyUsages.indexOf)
        throw new SyntaxError('Key usages not defined');

    var publicUsages = keyUsages.filter(function (value) {
        return value !== 'sign';
    });
    var privateUsages = keyUsages.filter(function (value) {
        return value !== 'verify';
    });

    return {
        publicKey: convertKey(publicAlgorithm, extractable, publicUsages, publicBuffer, 'public'),
        privateKey: convertKey(privateAlgorithm, extractable, privateUsages, privateBuffer, 'private')
    };
}

// Swap bytes in buffer
function swapBytes(src: any): ArrayBuffer {
    if (src instanceof ArrayBuffer)
        src = new Uint8Array(src);
    var dst = new Uint8Array(src.length);
    for (var i = 0, n = src.length; i < n; i++)
        dst[n - i - 1] = src[i];
    return dst.buffer;
}

// Worker handle
let worker: any, tasks: any[] = [], sequence = 0;
const baseUrl = '', nameSuffix = '';

// Executor for any method
function execute(algorithm: any, method: string, args?: any[]): Promise<any> {
    return new Promise(function (resolve, reject) {
        try {
            if (worker) {
                var id = ++sequence;
                tasks.push({
                    id: id,
                    resolve: resolve,
                    reject: reject
                });
                worker.postMessage({
                    id: id, algorithm: algorithm,
                    method: method, args: args
                });
            } else {
                if (gostEngine)
                    resolve(gostEngine.execute(algorithm, method, args || []));
                else
                    reject(new OperationError('Module gostEngine not found'));
            }
        } catch (error) {
            reject(error);
        }
    });
}

// Self resolver
function call(callback: Function) {
    try {
        callback();
    } catch (e) {
    }
}

export class SubtleCrypto {
    encrypt(algorithm: any, key: any, data: ArrayBuffer): Promise<ArrayBuffer> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.encrypt(algorithm, key, data);

            algorithm = normalize(algorithm, 'encrypt');
            return execute(algorithm, 'encrypt',
                    [extractKey('encrypt', algorithm, key), data]);
        });
    }

    decrypt(algorithm: any, key: any, data: ArrayBuffer): Promise<ArrayBuffer> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.decrypt(algorithm, key, data);

            algorithm = normalize(algorithm, 'decrypt');
            return execute(algorithm, 'decrypt',
                    [extractKey('decrypt', algorithm, key), data]);
        });
    }

    sign(algorithm: any, key: any, data: ArrayBuffer): Promise<any> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.sign(algorithm, key, data);

            algorithm = normalize(algorithm, 'sign');
            var value = execute(algorithm, 'sign',
                    [extractKey('sign', algorithm, key), data]).then(function (data) {
                if (algorithm.procreator === 'SC' && algorithm.mode === 'SIGN') {
                    data = (global as any).gostCrypto.asn1.GostSignature.encode(data);
                }
                return data;
            });
            return value;
        });
    }

    verify(algorithm: any, key: any, signature: any, data: ArrayBuffer): Promise<boolean> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.verify(algorithm, key, signature, data);

            algorithm = normalize(algorithm, 'verify');
            if (algorithm.procreator === 'SC' && algorithm.mode === 'SIGN') {
                var obj = (global as any).gostCrypto.asn1.GostSignature.decode(signature);
                signature = { r: obj.r, s: obj.s };
            }
            return execute(algorithm, 'verify',
                    [extractKey('verify', algorithm, key), signature, data]);
        });
    }

    digest(algorithm: any, data: ArrayBuffer): Promise<ArrayBuffer> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.digest(algorithm, data);

            algorithm = normalize(algorithm, 'digest');
            return execute(algorithm, 'digest', [data]);
        });
    }

    generateKey(algorithm: any, extractable: boolean, keyUsages: string[]): Promise<any> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.generateKey(algorithm, extractable, keyUsages);

            var privateAlgorithm = algorithm.privateKey,
                    publicAlgorithm = algorithm.publicKey;
            algorithm = normalize(algorithm, 'generateKey');
            if (privateAlgorithm)
                privateAlgorithm = normalize(privateAlgorithm, 'generateKey');
            else
                privateAlgorithm = algorithm;
            if (publicAlgorithm)
                publicAlgorithm = normalize(publicAlgorithm, 'generateKey');
            else
                publicAlgorithm = algorithm;
            return execute(algorithm, 'generateKey', []).then(function (data) {
                if (data.publicKey && data.privateKey)
                    return convertKeyPair(publicAlgorithm, privateAlgorithm, extractable, keyUsages, data.publicKey, data.privateKey);
                else
                    return convertKey(algorithm, extractable, keyUsages, data);
            });
        });
    }

    deriveKey(algorithm: any, baseKey: any, derivedKeyType: any, extractable: boolean, keyUsages: string[]): Promise<any> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.deriveKey(algorithm, baseKey,
                        derivedKeyType, extractable, keyUsages);

            algorithm = normalize(algorithm, 'deriveKey');
            derivedKeyType = normalize(derivedKeyType, 'generateKey');
            algorithm.keySize = derivedKeyType.keySize;
            if (algorithm['public']) {
                algorithm['public'].algorithm = normalize(algorithm['public'].algorithm);
                algorithm['public'] = extractKey('deriveKey', algorithm, algorithm['public']);
            }
            return execute(algorithm, 'deriveKey', [extractKey('deriveKey', algorithm, baseKey)]).then(function (data) {
                return convertKey(derivedKeyType, extractable, keyUsages, data);
            });
        });
    }

    deriveBits(algorithm: any, baseKey: any, length: number): Promise<ArrayBuffer> {
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.deriveBits(algorithm, baseKey, length);

            algorithm = normalize(algorithm, 'deriveBits');
            if (algorithm['public'])
                algorithm['public'] = extractKey('deriveBits', algorithm, algorithm['public']);
            return execute(algorithm, 'deriveBits', [extractKey('deriveBits', algorithm, baseKey), length]);
        });
    }

    importKey(format: string, keyData: any, algorithm: any, extractable: boolean, keyUsages: string[]): Promise<any> {
        var type: string | undefined;
        return new Promise(call).then(function () {
            if (checkNative(algorithm))
                return rootCrypto.subtle.importKey(format, keyData, algorithm, extractable, keyUsages);

            if (format === 'raw') {
                algorithm = normalize(algorithm, 'importKey');
                if (keyUsages && keyUsages.indexOf) {
                    var name = algorithm.name.toUpperCase().replace(/[\.\s]/g, '');
                    if (name.indexOf('3410') >= 0 && keyUsages.indexOf('sign') >= 0)
                        type = 'private';
                    else if (name.indexOf('3410') >= 0 && keyUsages.indexOf('verify') >= 0)
                        type = 'public';
                }
                return keyData;
            } else {
                var key: any;
                if (format === 'pkcs8')
                    key = (global as any).gostCrypto.asn1.GostPrivateKeyInfo.decode(keyData).object;
                else if (format === 'spki')
                    key = (global as any).gostCrypto.asn1.GostSubjectPublicKeyInfo.decode(keyData).object;
                else
                    throw new NotSupportedError('Key format not supported');

                algorithm = normalize(key.algorithm, 'importKey');
                type = key.type;
                if (extractable !== false)
                    extractable = extractable || key.extractable;
                if (keyUsages) {
                    for (var i = 0; i < keyUsages.length; i++) {
                        if (key.usages.indexOf(keyUsages[i]) < 0)
                            throw DataError('Key usage not valid for this key');
                    }
                } else
                    keyUsages = key.usages;
                var data = key.buffer, keySize = algorithm.keySize, dataLen = data.byteLength;
                if (type === 'public' || keySize === dataLen)
                    return data;
                else {
                    // Remove private key masks
                    if (dataLen % keySize > 0)
                        throw new DataError('Invalid key size');
                    algorithm.mode = 'MASK';
                    algorithm.procreator = 'VN';
                    var chain: any[] = [];
                    for (var i = keySize; i < dataLen; i += keySize) {
                        chain.push((function (mask: any) {
                            return function (data: any): Promise<any> {
                                return execute(algorithm, 'unwrapKey', [mask, data]).then(function (data: any) {
                                    var next = chain.pop();
                                    if (next)
                                        return next(data);
                                    else {
                                        delete algorithm.mode;
                                        return data;
                                    }
                                });
                            };
                        })(new Uint8Array(data, i, keySize)));
                    }
                    return chain.pop()(new Uint8Array(data, 0, keySize));
                }
            }
        }).then(function (data) {
            return convertKey(algorithm, extractable, keyUsages, data, type);
        });
    }

    exportKey(format: string, key: any): Promise<any> {
        return new Promise(call).then(function () {
            if (key && checkNative(key.algorithm))
                return rootCrypto.subtle.exportKey(format, key);

            if (!key.extractable)
                throw new InvalidAccessError('Key not extractable');

            var raw = extractKey(null, null, key);
            if (format === 'raw')
                return raw;
            else if (format === 'pkcs8' && key.algorithm && key.algorithm.id) {
                if (key.algorithm.procreator === 'VN') {
                    // Add masks for ViPNet
                    var algorithm = key.algorithm, mask: any;
                    algorithm.mode = 'MASK';
                    return execute(algorithm, 'generateKey').then(function (data) {
                        mask = data;
                        return execute(algorithm, 'wrapKey', [mask, key.buffer]);
                    }).then(function (data) {
                        delete algorithm.mode;
                        var d = new Uint8Array(data.byteLength + mask.byteLength);
                        d.set(new Uint8Array(data, 0, data.byteLength));
                        d.set(new Uint8Array(mask, 0, mask.byteLength), data.byteLength);
                        var buffer: any = d.buffer;
                        buffer.enclosed = true;
                        return (global as any).gostCrypto.asn1.GostPrivateKeyInfo.encode({
                            algorithm: algorithm,
                            buffer: buffer
                        });
                    });
                } else
                    return (global as any).gostCrypto.asn1.GostPrivateKeyInfo.encode(key);
            } else if (format === 'spki' && key.algorithm && key.algorithm.id)
                return (global as any).gostCrypto.asn1.GostSubjectPublicKeyInfo.encode(key);
            else
                throw new NotSupportedError('Key format not supported');
        });
    }

    wrapKey(format: string, key: any, wrappingKey: any, wrapAlgorithm: any): Promise<ArrayBuffer> {
        return new Promise(call).then(function () {
            if (checkNative(wrapAlgorithm))
                return rootCrypto.subtle.wrapKey(format, key, wrappingKey, wrapAlgorithm);

            wrapAlgorithm = normalize(wrapAlgorithm, 'wrapKey');
            var keyData = extractKey(null, null, key);
            if (wrapAlgorithm.procreator === 'SC' && key.type === 'private')
                keyData = swapBytes(keyData);
            return execute(wrapAlgorithm, 'wrapKey',
                    [extractKey('wrapKey', wrapAlgorithm, wrappingKey), keyData]).then(function (data) {
                if (format === 'raw')
                    return data;
                else
                    throw new NotSupportedError('Key format not supported');
            });
        });
    }

    unwrapKey(format: string, wrappedKey: ArrayBuffer, unwrappingKey: any,
            unwrapAlgorithm: any, unwrappedKeyAlgorithm: any, extractable: boolean, keyUsages: string[]): Promise<any> {
        return new Promise(call).then(function () {
            if (checkNative(unwrapAlgorithm))
                return rootCrypto.subtle.unwrapKey(format, wrappedKey, unwrappingKey,
                        unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages);

            unwrapAlgorithm = normalize(unwrapAlgorithm, 'unwrapKey');
            unwrappedKeyAlgorithm = normalize(unwrappedKeyAlgorithm, 'importKey');
            if (format !== 'raw')
                throw new NotSupportedError('Key format not supported');

            return execute(unwrapAlgorithm, 'unwrapKey', [extractKey('unwrapKey', unwrapAlgorithm, unwrappingKey), wrappedKey]).then(function (data) {
                var type: string | undefined;
                if (unwrappedKeyAlgorithm && unwrappedKeyAlgorithm.name) {
                    var name = unwrappedKeyAlgorithm.name.toUpperCase().replace(/[\.\s]/g, '');
                    if (name.indexOf('3410') >= 0 && keyUsages.indexOf('sign') >= 0)
                        type = 'private';
                    else if (name.indexOf('3410') >= 0 && keyUsages.indexOf('verify') >= 0)
                        type = 'public';
                }
                if (unwrapAlgorithm.procreator === 'SC' && type === 'private')
                    data = swapBytes(data);
                return convertKey(unwrappedKeyAlgorithm, extractable, keyUsages, data, type);
            });
        });
    }
}

export class GostCrypto {
    subtle = new SubtleCrypto();

    getRandomValues(array: any) {
        // Execute randomizer
        const randomSource = new GostRandom();
        if (randomSource.getRandomValues)
            randomSource.getRandomValues(array);
        else if (rootCrypto && rootCrypto.getRandomValues)
            rootCrypto.getRandomValues(array);
        else
            throw new NotSupportedError('Random generator not found');
    }

    // Placeholders for other components
    asn1: any;
    cert: any;
    security: any;
    coding: any;
    cms: any;
    keys: any;
}
