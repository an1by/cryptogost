/**
 * @file GOST 34.10-2012 signature function with 1024/512 bits digest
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
import { GostCipher } from './gostCipher';
import { GostDigest } from './gostDigest';
import { GostSign } from './gostSign';

const root: any = typeof self !== 'undefined' ? self : global;

function defineEngine(method: string, algorithm: any) {
    if (!algorithm)
        throw new (root.SyntaxError || Error)('Algorithm not defined');

    if (!algorithm.name)
        throw new (root.SyntaxError || Error)('Algorithm name not defined');

    const name = algorithm.name, mode = algorithm.mode;
    if ((name === 'GOST 28147' || name === 'GOST R 34.12' || name === 'RC2') && (method === 'generateKey' ||
            (mode === 'MAC' && (method === 'sign' || method === 'verify')) ||
            ((mode === 'KW' || mode === 'MASK') && (method === 'wrapKey' || method === 'unwrapKey')) ||
            ((!mode || mode === 'ES') && (method === 'encrypt' || method === 'decrypt')))) {
        return 'GostCipher';

    } else if ((name === 'GOST R 34.11' || name === 'SHA') && (method === 'digest' ||
            (mode === 'HMAC' && (method === 'sign' || method === 'verify' || method === 'generateKey')) ||
            ((mode === 'KDF' || mode === 'PBKDF2' || mode === 'PFXKDF' || mode === 'CPKDF') &&
                    (method === 'deriveKey' || method === 'deriveBits' || method === 'generateKey')))) {
        return 'GostDigest';

    } else if (name === 'GOST R 34.10' && (method === 'generateKey' ||
            ((!mode || mode === 'SIGN') && (method === 'sign' || method === 'verify')) ||
            (mode === 'MASK' && (method === 'wrapKey' || method === 'unwrapKey')) ||
            (mode === 'DH' && (method === 'deriveKey' || method === 'deriveBits')))) {
        return 'GostSign';
    } else
        throw new (root.NotSupportedError || Error)('Algorithm ' + name + '-' + mode + ' is not valid for ' + method);
}

/**
 * Object implements dedicated Web Workers and provide a simple way to create 
 * and run GOST cryptographic algorithms in background thread. 
 * 
 * Object provide interface to GOST low-level cryptogric classes:
 *  <ul>
 *      <li>GostCipher - implementation of GOST 28147, GOST R 34.12, GOST R 34.13 Encryption algorithms. Reference {@link http://tools.ietf.org/html/rfc5830}</li>
 *      <li>GostDigest - implementation of GOST R 34.11 Hash Function algorithms. References {@link http://tools.ietf.org/html/rfc5831} and {@link http://tools.ietf.org/html/rfc6986}</li>
 *      <li>GostSign - implementation of GOST R 34.10 Digital Signature algorithms. References {@link http://tools.ietf.org/html/rfc5832} and {@link http://tools.ietf.org/html/rfc7091}</li>
 *  </ul>
 * @namespace gostEngine
 */
export const gostEngine = {
    /**
     * gostEngine.execute(algorithm, method, args) Entry point to execution 
     * all low-level GOST cryptographic methods
     * 
     *  <ul>
     *      <li>Determine the appropriate engine for a given execution method</li>
     *      <li>Create cipher object for determineted engine</li>
     *      <li>Execute method of cipher with given args</li>
     *  </ul>
     * 
     * @param {AlgorithmIndentifier} algorithm Algorithm identifier
     * @param {string} method Crypto method for execution
     * @param {Array} args Method arguments (keys, data, additional parameters)
     * @returns {(CryptoOperationData|Key|KeyPair|boolean)} Result of method execution
     */
    execute: function (algorithm: any, method: string, args: any[]): any {
        // Define engine for GOST algorithms
        const engine = defineEngine(method, algorithm);
        // Create cipher 
        const cipher: any = (this as any)['get' + engine](algorithm);
        // Execute method
        return cipher[method].apply(cipher, args);
    },
    /**
     * gostEngine.getGostCipher(algorithm) returns GOST 28147 / GOST R 34.12 cipher instance
     * 
     * @param {AlgorithmIndentifier} algorithm Algorithm identifier
     * @returns {GostCipher} Instance of GostCipher
     */
    getGostCipher: function (algorithm: any): GostCipher {
        return new GostCipher(algorithm);
    },
    /**
     * gostEngine.getGostDigest(algorithm) returns GOST R 34.11 cipher instance
     * 
     * @param {AlgorithmIndentifier} algorithm Algorithm identifier
     * @returns {GostDigest} Instance of GostDigest
     */
    getGostDigest: function (algorithm: any): GostDigest {
        return new GostDigest(algorithm);
    },
    /**
     * gostEngine.getGostSign(algorithm) returns GOST R 34.10 cipher instance
     * 
     * @param {AlgorithmIndentifier} algorithm Algorithm identifier
     * @returns {GostSign} Instance of GostSign
     */
    getGostSign: function (algorithm: any): GostSign {
        return new GostSign(algorithm);
    }
};

// Worker for gostCripto method execution
if (root.importScripts) {
    /**
     * Method called when SubtleCrypto calls its own postMessage() 
     * method with data parameter: algorithm, method and arg.<br>
     * Call method execute and postMessage() results to onmessage event handler 
     * in the main process.<br>
     * If error occured onerror event handler executed in main process.
     * 
     * @param {MessageEvent} event Message event with data {algorithm, method, args}
     */
    root.onmessage = function (event: any) {
        try {
            (root as any).postMessage({
                id: event.data.id,
                result: gostEngine.execute(event.data.algorithm,
                        event.data.method, event.data.args)});
        } catch (e: any) {
            (root as any).postMessage({
                id: event.data.id,
                error: e.message
            });
        }
    };
}
