/**
 * @file GOST 28147-89/GOST R 34.12-2015/GOST R 32.13-2015 Encryption Algorithm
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

const root: any = typeof self !== 'undefined' ? self : global;
const rootCrypto = root.crypto || root.msCrypto;
const CryptoOperationData = root.ArrayBuffer;
const SyntaxError = root.SyntaxError || root.Error;
const DataError = root.DataError || root.Error;
const NotSupportedError = root.NotSupportedError || root.Error;

/*
 * Check supported
 * This implementation support only Little Endian arhitecture
 */
const littleEndian = (function () {
    const buffer = new CryptoOperationData(2);
    new DataView(buffer).setInt16(0, 256, true);
    return new Int16Array(buffer)[0] === 256;
})();

// Default initial vector
const defaultIV = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]);

// Predefined sBox collection
const sBoxes: Record<string, number[]> = {
    'E-TEST': [
        0x4, 0x2, 0xF, 0x5, 0x9, 0x1, 0x0, 0x8, 0xE, 0x3, 0xB, 0xC, 0xD, 0x7, 0xA, 0x6,
        0xC, 0x9, 0xF, 0xE, 0x8, 0x1, 0x3, 0xA, 0x2, 0x7, 0x4, 0xD, 0x6, 0x0, 0xB, 0x5,
        0xD, 0x8, 0xE, 0xC, 0x7, 0x3, 0x9, 0xA, 0x1, 0x5, 0x2, 0x4, 0x6, 0xF, 0x0, 0xB,
        0xE, 0x9, 0xB, 0x2, 0x5, 0xF, 0x7, 0x1, 0x0, 0xD, 0xC, 0x6, 0xA, 0x4, 0x3, 0x8,
        0x3, 0xE, 0x5, 0x9, 0x6, 0x8, 0x0, 0xD, 0xA, 0xB, 0x7, 0xC, 0x2, 0x1, 0xF, 0x4,
        0x8, 0xF, 0x6, 0xB, 0x1, 0x9, 0xC, 0x5, 0xD, 0x3, 0x7, 0xA, 0x0, 0xE, 0x2, 0x4,
        0x9, 0xB, 0xC, 0x0, 0x3, 0x6, 0x7, 0x5, 0x4, 0x8, 0xE, 0xF, 0x1, 0xA, 0x2, 0xD,
        0xC, 0x6, 0x5, 0x2, 0xB, 0x0, 0x9, 0xD, 0x3, 0xE, 0x7, 0xA, 0xF, 0x4, 0x1, 0x8
    ],
    'E-A': [
        0x9, 0x6, 0x3, 0x2, 0x8, 0xB, 0x1, 0x7, 0xA, 0x4, 0xE, 0xF, 0xC, 0x0, 0xD, 0x5,
        0x3, 0x7, 0xE, 0x9, 0x8, 0xA, 0xF, 0x0, 0x5, 0x2, 0x6, 0xC, 0xB, 0x4, 0xD, 0x1,
        0xE, 0x4, 0x6, 0x2, 0xB, 0x3, 0xD, 0x8, 0xC, 0xF, 0x5, 0xA, 0x0, 0x7, 0x1, 0x9,
        0xE, 0x7, 0xA, 0xC, 0xD, 0x1, 0x3, 0x9, 0x0, 0x2, 0xB, 0x4, 0xF, 0x8, 0x5, 0x6,
        0xB, 0x5, 0x1, 0x9, 0x8, 0xD, 0xF, 0x0, 0xE, 0x4, 0x2, 0x3, 0xC, 0x7, 0xA, 0x6,
        0x3, 0xA, 0xD, 0xC, 0x1, 0x2, 0x0, 0xB, 0x7, 0x5, 0x9, 0x4, 0x8, 0xF, 0xE, 0x6,
        0x1, 0xD, 0x2, 0x9, 0x7, 0xA, 0x6, 0x0, 0x8, 0xC, 0x4, 0x5, 0xF, 0x3, 0xB, 0xE,
        0xB, 0xA, 0xF, 0x5, 0x0, 0xC, 0xE, 0x8, 0x6, 0x2, 0x3, 0x9, 0x1, 0x7, 0xD, 0x4
    ],
    'E-B': [
        0x8, 0x4, 0xB, 0x1, 0x3, 0x5, 0x0, 0x9, 0x2, 0xE, 0xA, 0xC, 0xD, 0x6, 0x7, 0xF,
        0x0, 0x1, 0x2, 0xA, 0x4, 0xD, 0x5, 0xC, 0x9, 0x7, 0x3, 0xF, 0xB, 0x8, 0x6, 0xE,
        0xE, 0xC, 0x0, 0xA, 0x9, 0x2, 0xD, 0xB, 0x7, 0x5, 0x8, 0xF, 0x3, 0x6, 0x1, 0x4,
        0x7, 0x5, 0x0, 0xD, 0xB, 0x6, 0x1, 0x2, 0x3, 0xA, 0xC, 0xF, 0x4, 0xE, 0x9, 0x8,
        0x2, 0x7, 0xC, 0xF, 0x9, 0x5, 0xA, 0xB, 0x1, 0x4, 0x0, 0xD, 0x6, 0x8, 0xE, 0x3,
        0x8, 0x3, 0x2, 0x6, 0x4, 0xD, 0xE, 0xB, 0xC, 0x1, 0x7, 0xF, 0xA, 0x0, 0x9, 0x5,
        0x5, 0x2, 0xA, 0xB, 0x9, 0x1, 0xC, 0x3, 0x7, 0x4, 0xD, 0x0, 0x6, 0xF, 0x8, 0xE,
        0x0, 0x4, 0xB, 0xE, 0x8, 0x3, 0x7, 0x1, 0xA, 0x2, 0x9, 0x6, 0xF, 0xD, 0x5, 0xC
    ],
    'E-C': [
        0x1, 0xB, 0xC, 0x2, 0x9, 0xD, 0x0, 0xF, 0x4, 0x5, 0x8, 0xE, 0xA, 0x7, 0x6, 0x3,
        0x0, 0x1, 0x7, 0xD, 0xB, 0x4, 0x5, 0x2, 0x8, 0xE, 0xF, 0xC, 0x9, 0xA, 0x6, 0x3,
        0x8, 0x2, 0x5, 0x0, 0x4, 0x9, 0xF, 0xA, 0x3, 0x7, 0xC, 0xD, 0x6, 0xE, 0x1, 0xB,
        0x3, 0x6, 0x0, 0x1, 0x5, 0xD, 0xA, 0x8, 0xB, 0x2, 0x9, 0x7, 0xE, 0xF, 0xC, 0x4,
        0x8, 0xD, 0xB, 0x0, 0x4, 0x5, 0x1, 0x2, 0x9, 0x3, 0xC, 0xE, 0x6, 0xF, 0xA, 0x7,
        0xC, 0x9, 0xB, 0x1, 0x8, 0xE, 0x2, 0x4, 0x7, 0x3, 0x6, 0x5, 0xA, 0x0, 0xF, 0xD,
        0xA, 0x9, 0x6, 0x8, 0xD, 0xE, 0x2, 0x0, 0xF, 0x3, 0x5, 0xB, 0x4, 0x1, 0xC, 0x7,
        0x7, 0x4, 0x0, 0x5, 0xA, 0x2, 0xF, 0xE, 0xC, 0x6, 0x1, 0xB, 0xD, 0x9, 0x3, 0x8
    ],
    'E-D': [
        0xF, 0xC, 0x2, 0xA, 0x6, 0x4, 0x5, 0x0, 0x7, 0x9, 0xE, 0xD, 0x1, 0xB, 0x8, 0x3,
        0xB, 0x6, 0x3, 0x4, 0xC, 0xF, 0xE, 0x2, 0x7, 0xD, 0x8, 0x0, 0x5, 0xA, 0x9, 0x1,
        0x1, 0xC, 0xB, 0x0, 0xF, 0xE, 0x6, 0x5, 0xA, 0xD, 0x4, 0x8, 0x9, 0x3, 0x7, 0x2,
        0x1, 0x5, 0xE, 0xC, 0xA, 0x7, 0x0, 0xD, 0x6, 0x2, 0xB, 0x4, 0x9, 0x3, 0xF, 0x8,
        0x0, 0xC, 0x8, 0x9, 0xD, 0x2, 0xA, 0xB, 0x7, 0x3, 0x6, 0x5, 0x4, 0xE, 0xF, 0x1,
        0x8, 0x0, 0xF, 0x3, 0x2, 0x5, 0xE, 0xB, 0x1, 0xA, 0x4, 0x7, 0xC, 0x9, 0xD, 0x6,
        0x3, 0x0, 0x6, 0xF, 0x1, 0xE, 0x9, 0x2, 0xD, 0x8, 0xC, 0x4, 0xB, 0xA, 0x5, 0x7,
        0x1, 0xA, 0x6, 0x8, 0xF, 0xB, 0x0, 0x4, 0xC, 0x3, 0x5, 0x9, 0x7, 0xD, 0x2, 0xE
    ],
    'E-SC': [
        0x3, 0x6, 0x1, 0x0, 0x5, 0x7, 0xd, 0x9, 0x4, 0xb, 0x8, 0xc, 0xe, 0xf, 0x2, 0xa,
        0x7, 0x1, 0x5, 0x2, 0x8, 0xb, 0x9, 0xc, 0xd, 0x0, 0x3, 0xa, 0xf, 0xe, 0x4, 0x6,
        0xf, 0x1, 0x4, 0x6, 0xc, 0x8, 0x9, 0x2, 0xe, 0x3, 0x7, 0xa, 0xb, 0xd, 0x5, 0x0,
        0x3, 0x4, 0xf, 0xc, 0x5, 0x9, 0xe, 0x0, 0x6, 0x8, 0x7, 0xa, 0x1, 0xb, 0xd, 0x2,
        0x6, 0x9, 0x0, 0x7, 0xb, 0x8, 0x4, 0xc, 0x2, 0xe, 0xa, 0xf, 0x1, 0xd, 0x5, 0x3,
        0x6, 0x1, 0x2, 0xf, 0x0, 0xb, 0x9, 0xc, 0x7, 0xd, 0xa, 0x5, 0x8, 0x4, 0xe, 0x3,
        0x0, 0x2, 0xe, 0xc, 0x9, 0x1, 0x4, 0x7, 0x3, 0xf, 0x6, 0x8, 0xa, 0xd, 0xb, 0x5,
        0x5, 0x2, 0xb, 0x8, 0x4, 0xc, 0x7, 0x1, 0xa, 0x6, 0xe, 0x0, 0x9, 0x3, 0xd, 0xf
    ],
    'E-Z': [// This is default S-box in according to draft of new standard
        0xc, 0x4, 0x6, 0x2, 0xa, 0x5, 0xb, 0x9, 0xe, 0x8, 0xd, 0x7, 0x0, 0x3, 0xf, 0x1,
        0x6, 0x8, 0x2, 0x3, 0x9, 0xa, 0x5, 0xc, 0x1, 0xe, 0x4, 0x7, 0xb, 0xd, 0x0, 0xf,
        0xb, 0x3, 0x5, 0x8, 0x2, 0xf, 0xa, 0xd, 0xe, 0x1, 0x7, 0x4, 0xc, 0x9, 0x6, 0x0,
        0xc, 0x8, 0x2, 0x1, 0xd, 0x4, 0xf, 0x6, 0x7, 0x0, 0xa, 0x5, 0x3, 0xe, 0x9, 0xb,
        0x7, 0xf, 0x5, 0xa, 0x8, 0x1, 0x6, 0xd, 0x0, 0x9, 0x3, 0xe, 0xb, 0x4, 0x2, 0xc,
        0x5, 0xd, 0xf, 0x6, 0x9, 0x2, 0xc, 0xa, 0xb, 0x7, 0x8, 0x1, 0x4, 0x3, 0xe, 0x0,
        0x8, 0xe, 0x2, 0x5, 0x6, 0x9, 0x1, 0xc, 0xf, 0x4, 0xb, 0x0, 0xd, 0xa, 0x3, 0x7,
        0x1, 0x7, 0xe, 0xd, 0x0, 0x5, 0x8, 0x3, 0x4, 0xf, 0xa, 0x6, 0x9, 0xc, 0xb, 0x2
    ],
    //S-box for digest
    'D-TEST': [
        0x4, 0xA, 0x9, 0x2, 0xD, 0x8, 0x0, 0xE, 0x6, 0xB, 0x1, 0xC, 0x7, 0xF, 0x5, 0x3,
        0xE, 0xB, 0x4, 0xC, 0x6, 0xD, 0xF, 0xA, 0x2, 0x3, 0x8, 0x1, 0x0, 0x7, 0x5, 0x9,
        0x5, 0x8, 0x1, 0xD, 0xA, 0x3, 0x4, 0x2, 0xE, 0xF, 0xC, 0x7, 0x6, 0x0, 0x9, 0xB,
        0x7, 0xD, 0xA, 0x1, 0x0, 0x8, 0x9, 0xF, 0xE, 0x4, 0x6, 0xC, 0xB, 0x2, 0x5, 0x3,
        0x6, 0xC, 0x7, 0x1, 0x5, 0xF, 0xD, 0x8, 0x4, 0xA, 0x9, 0xE, 0x0, 0x3, 0xB, 0x2,
        0x4, 0xB, 0xA, 0x0, 0x7, 0x2, 0x1, 0xD, 0x3, 0x6, 0x8, 0x5, 0x9, 0xC, 0xF, 0xE,
        0xD, 0xB, 0x4, 0x1, 0x3, 0xF, 0x5, 0x9, 0x0, 0xA, 0xE, 0x7, 0x6, 0x8, 0x2, 0xC,
        0x1, 0xF, 0xD, 0x0, 0x5, 0x7, 0xA, 0x4, 0x9, 0x2, 0x3, 0xE, 0x6, 0xB, 0x8, 0xC
    ],
    'D-A': [
        0xA, 0x4, 0x5, 0x6, 0x8, 0x1, 0x3, 0x7, 0xD, 0xC, 0xE, 0x0, 0x9, 0x2, 0xB, 0xF,
        0x5, 0xF, 0x4, 0x0, 0x2, 0xD, 0xB, 0x9, 0x1, 0x7, 0x6, 0x3, 0xC, 0xE, 0xA, 0x8,
        0x7, 0xF, 0xC, 0xE, 0x9, 0x4, 0x1, 0x0, 0x3, 0xB, 0x5, 0x2, 0x6, 0xA, 0x8, 0xD,
        0x4, 0xA, 0x7, 0xC, 0x0, 0xF, 0x2, 0x8, 0xE, 0x1, 0x6, 0x5, 0xD, 0xB, 0x9, 0x3,
        0x7, 0x6, 0x4, 0xB, 0x9, 0xC, 0x2, 0xA, 0x1, 0x8, 0x0, 0xE, 0xF, 0xD, 0x3, 0x5,
        0x7, 0x6, 0x2, 0x4, 0xD, 0x9, 0xF, 0x0, 0xA, 0x1, 0x5, 0xB, 0x8, 0xE, 0xC, 0x3,
        0xD, 0xE, 0x4, 0x1, 0x7, 0x0, 0x5, 0xA, 0x3, 0xC, 0x8, 0xF, 0x6, 0x2, 0x9, 0xB,
        0x1, 0x3, 0xA, 0x9, 0x5, 0xB, 0x4, 0xF, 0x8, 0x6, 0x7, 0xE, 0xD, 0x0, 0x2, 0xC
    ],
    'D-SC': [
        0xb, 0xd, 0x7, 0x0, 0x5, 0x4, 0x1, 0xf, 0x9, 0xe, 0x6, 0xa, 0x3, 0xc, 0x8, 0x2,
        0x1, 0x2, 0x7, 0x9, 0xd, 0xb, 0xf, 0x8, 0xe, 0xc, 0x4, 0x0, 0x5, 0x6, 0xa, 0x3,
        0x5, 0x1, 0xd, 0x3, 0xf, 0x6, 0xc, 0x7, 0x9, 0x8, 0xb, 0x2, 0x4, 0xe, 0x0, 0xa,
        0xd, 0x1, 0xb, 0x4, 0x9, 0xc, 0xe, 0x0, 0x7, 0x5, 0x8, 0xf, 0x6, 0x2, 0xa, 0x3,
        0x2, 0xd, 0xa, 0xf, 0x9, 0xb, 0x3, 0x7, 0x8, 0xc, 0x5, 0xe, 0x6, 0x0, 0x1, 0x4,
        0x0, 0x4, 0x6, 0xc, 0x5, 0x3, 0x8, 0xd, 0xa, 0xb, 0xf, 0x2, 0x1, 0x9, 0x7, 0xe,
        0x1, 0x3, 0xc, 0x8, 0xa, 0x6, 0xb, 0x0, 0x2, 0xe, 0x7, 0x9, 0xf, 0x4, 0x5, 0xd,
        0xa, 0xb, 0x6, 0x0, 0x1, 0x3, 0x4, 0x7, 0xe, 0xd, 0x5, 0xf, 0x8, 0x2, 0x9, 0xc
    ]
};

const C = new Uint8Array([
    0x69, 0x00, 0x72, 0x22, 0x64, 0xC9, 0x04, 0x23,
    0x8D, 0x3A, 0xDB, 0x96, 0x46, 0xE9, 0x2A, 0xC4,
    0x18, 0xFE, 0xAC, 0x94, 0x00, 0xED, 0x07, 0x12,
    0xC0, 0x86, 0xDC, 0xC2, 0xEF, 0x4C, 0xA9, 0x2B
]);

function signed(x: number) {
    return x >= 0x80000000 ? x - 0x100000000 : x;
}

function unsigned(x: number) {
    return x < 0 ? x + 0x100000000 : x;
}

// Set random values into Uint8Arry
// Random generator
function randomSeed(e: Uint8Array) {
    const randomSource = new GostRandom();
    if (randomSource.getRandomValues)
        randomSource.getRandomValues(e);
    else
        throw new NotSupportedError('Random generator not found');
}

// Get buffer
function getBuffer(d: any) {
    if (d instanceof CryptoOperationData)
        return d;
    else if (d && d.buffer && d.buffer instanceof CryptoOperationData)
        return d.byteOffset === 0 && d.byteLength === d.buffer.byteLength ?
                d.buffer : new Uint8Array(new Uint8Array(d, d.byteOffset, d.byteLength)).buffer;
    else
        throw new DataError('CryptoOperationData required');
}

// Get byte array
function byteArray(d: any) {
    return new Uint8Array(getBuffer(d));
}

// Clone byte array
function cloneArray(d: any) {
    return new Uint8Array(byteArray(d));
}


// Get int32 array
function intArray(d: any) {
    return new Int32Array(getBuffer(d));
}

// Swap bytes for version 2015
function swap32(b: number) {
    return ((b & 0xff) << 24)
            | ((b & 0xff00) << 8)
            | ((b >> 8) & 0xff00)
            | ((b >> 24) & 0xff);
}

// Mult table for R function
const multTable = (function () {

    // Multiply two numbers in the GF(2^8) finite field defined 
    // by the polynomial x^8 + x^7 + x^6 + x + 1 = 0 */
    function gmul(a: number, b: number) {
        let p = 0, counter, carry;
        for (counter = 0; counter < 8; counter++) {
            if (b & 1)
                p ^= a;
            carry = a & 0x80; // detect if x^8 term is about to be generated 
            a = (a << 1) & 0xff;
            if (carry)
                a ^= 0xc3; // replace x^8 with x^7 + x^6 + x + 1 
            b >>= 1;
        }
        return p & 0xff;
    }

    // It is required only this values for R function
    //       0   1   2    3    4    5    6    7
    const x = [1, 16, 32, 133, 148, 192, 194, 251];
    const m: number[][] = [];
    for (let i = 0; i < 8; i++) {
        m[i] = [];
        for (let j = 0; j < 256; j++)
            m[i][j] = gmul(x[i], j);
    }
    return m;
})();

const kB = [4, 2, 3, 1, 6, 5, 0, 7, 0, 5, 6, 1, 3, 2, 4, 0];

// R - function
function funcR(d: Uint8Array) {
    let sum = 0;
    for (let i = 0; i < 16; i++)
        sum ^= multTable[kB[i]][d[i]];

    for (let i = 16; i > 0; --i)
        d[i] = d[i - 1];
    d[0] = sum;
}

function funcReverseR(d: Uint8Array) {
    const tmp = d[0];
    for (let i = 0; i < 15; i++)
        d[i] = d[i + 1];
    d[15] = tmp;

    let sum = 0;
    for (let i = 0; i < 16; i++)
        sum ^= multTable[kB[i]][d[i]];
    d[15] = sum;
}

// Nonlinear transformation
const kPi = [
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182
];

const kReversePi = (function () {
    const m: number[] = [];
    for (let i = 0, n = kPi.length; i < n; i++)
        m[kPi[i]] = i;
    return m;
})();

function funcS(d: Uint8Array) {
    for (let i = 0; i < 16; ++i)
        d[i] = kPi[d[i]];
}

function funcReverseS(d: Uint8Array) {
    for (let i = 0; i < 16; ++i)
        d[i] = kReversePi[d[i]];
}

function funcX(a: Uint8Array, b: Uint8Array) {
    for (let i = 0; i < 16; ++i)
        a[i] ^= b[i];
}

function funcL(d: Uint8Array) {
    for (let i = 0; i < 16; ++i)
        funcR(d);
}

function funcReverseL(d: Uint8Array) {
    for (let i = 0; i < 16; ++i)
        funcReverseR(d);
}

function funcLSX(a: Uint8Array, b: Uint8Array) {
    funcX(a, b);
    funcS(a);
    funcL(a);
}

function funcReverseLSX(a: Uint8Array, b: Uint8Array) {
    funcX(a, b);
    funcReverseL(a);
    funcReverseS(a);
}

function funcF(inputKey: Uint8Array, inputKeySecond: Uint8Array, iterationConst: Uint8Array) {
    const tmp = new Uint8Array(inputKey);
    funcLSX(inputKey, iterationConst);
    funcX(inputKey, inputKeySecond);
    inputKeySecond.set(tmp);
}

function funcC(number: number, d: Uint8Array) {
    for (let i = 0; i < 15; i++)
        d[i] = 0;
    d[15] = number;
    funcL(d);
}

const PITABLE = new Uint8Array([
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad
]);

export class GostCipher {
    name?: string;
    version: number;
    blockSize: number;
    keySize: number;
    mode: string;
    sBox: number[];
    iv: Uint8Array;
    shiftBits: number;
    keyMeshing: (k: any, s: any, i: number, key: any, e?: any) => any;
    keySchedule: (k: any, e?: any) => any;
    process: (k: any, d: any, ofs?: number, e?: any) => void;
    pad: (d: Uint8Array) => Uint8Array;
    unpad: (d: Uint8Array) => Uint8Array;
    macLength: number;
    ukm: any;
    effectiveLength: number;
    procreator: string;
    processMAC: (key: any, s: any, d: any) => void;
    encrypt: (k: any, d: any, iv?: any) => any;
    decrypt: (k: any, d: any, iv?: any) => any;
    wrapKey: (kek: any, cek: any) => any;
    unwrapKey: (kek: any, cek: any) => any;
    generateKey: () => any;

    constructor(algorithm: any) {
        algorithm = algorithm || {};

        this.name = algorithm.name || 'GOST 28147';
        this.version = algorithm.version || 1989;
        this.blockSize = (algorithm.length || 64) >> 3;
        this.keySize = 32;
        this.mode = algorithm.mode || 'ES';
        this.procreator = algorithm.procreator;

        // sBox
        const sBoxDefault = this.procreator === 'SC' ? 'E-SC' : 'E-A';
        const sBoxName = (typeof algorithm.sBox === 'string' ? algorithm.sBox : sBoxDefault).toUpperCase();
        this.sBox = algorithm.sBox instanceof Array ? algorithm.sBox : sBoxes[sBoxName];
        if (this.sBox && (this.sBox[0] as any) instanceof Array) {
            this.sBox = ([] as number[]).concat(...(this.sBox as any));
        }

        // iv
        this.iv = algorithm.iv ? byteArray(algorithm.iv) : (this.blockSize === 8 ? defaultIV : new Uint8Array(16));
        this.shiftBits = algorithm.shiftBits || (this.blockSize << 3);

        // Key meshing
        this.keyMeshing = (algorithm.keyMeshing || 'NO') === 'CP' ? this.keyMeshingCP.bind(this) : this.noKeyMeshing.bind(this);

        // Algorithm family
        if (this.name === 'RC2') {
            this.effectiveLength = algorithm.effectiveLength || 1024;
            this.keySchedule = this.keyScheduleRC2.bind(this);
            this.process = this.processRC2.bind(this);
        } else if (this.blockSize === 16) {
            this.keySchedule = this.keySchedule128.bind(this);
            this.process = this.process128.bind(this);
        } else if (this.version === 2015) {
            this.keySchedule = this.keySchedule15.bind(this);
            this.process = this.process15.bind(this);
        } else {
            this.keySchedule = this.keySchedule89.bind(this);
            this.process = this.process89.bind(this);
        }

        // Methods
        this.processMAC = ((this.blockSize === 16 || this.version === 2015) ? this.processMAC15 : this.processMAC89).bind(this);
        const blockMode = algorithm.block || 'ECB';
        switch (this.mode) {
            case 'ES':
                switch (blockMode) {
                    case 'ECB':
                        this.encrypt = this.encryptECB.bind(this);
                        this.decrypt = this.decryptECB.bind(this);
                        break;
                    case 'CFB':
                        this.encrypt = this.encryptCFB.bind(this);
                        this.decrypt = this.decryptCFB.bind(this);
                        break;
                    case 'OFB':
                        this.encrypt = this.processOFB.bind(this);
                        this.decrypt = this.processOFB.bind(this);
                        break;
                    case 'CTR':
                        if (this.blockSize === 16) {
                            this.encrypt = this.processCTR15.bind(this);
                            this.decrypt = this.processCTR15.bind(this);
                        } else {
                            this.encrypt = this.processCTR89.bind(this);
                            this.decrypt = this.processCTR89.bind(this);
                        }
                        break;
                    case 'CBC':
                        this.encrypt = this.encryptCBC.bind(this);
                        this.decrypt = this.decryptCBC.bind(this);
                        break;
                    default:
                        throw new NotSupportedError('Block mode ' + blockMode + ' not supported');
                }
                break;
            case 'MAC':
                (this as any).sign = this.signMAC.bind(this);
                (this as any).verify = this.verifyMAC.bind(this);
                this.macLength = algorithm.macLength || (this.blockSize << 2);
                break;
            case 'KW':
                const keyWrapping = algorithm.keyWrapping || 'NO';
                this.ukm = algorithm.ukm;
                switch (keyWrapping) {
                    case 'NO':
                        this.wrapKey = this.wrapKeyGOST.bind(this);
                        this.unwrapKey = this.unwrapKeyGOST.bind(this);
                        break;
                    case 'CP':
                        this.wrapKey = this.wrapKeyCP.bind(this);
                        this.unwrapKey = this.unwrapKeyCP.bind(this);
                        break;
                    case 'SC':
                        this.wrapKey = this.wrapKeySC.bind(this);
                        this.unwrapKey = this.unwrapKeySC.bind(this);
                        this.generateKey = this.generateWrappingKeySC.bind(this);
                        break;
                    default:
                        throw new NotSupportedError('Key wrapping ' + keyWrapping + ' not supported');
                }
                break;
            case 'MASK':
                this.wrapKey = this.wrapKeyMask.bind(this);
                this.unwrapKey = this.unwrapKeyMask.bind(this);
                break;
            default:
                throw new NotSupportedError('Algorithm mode ' + this.mode + ' not supported');
        }

        // Padding
        const padding = algorithm.padding || ((blockMode === 'CFB' || blockMode === 'CTR') ? 'NO' : 'ZERO');
        switch (padding) {
            case 'NO':
                this.pad = this.noPad.bind(this);
                this.unpad = this.noPad.bind(this);
                break;
            case 'PKCS5':
                this.pad = this.pkcs5Pad.bind(this);
                this.unpad = this.pkcs5Unpad.bind(this);
                break;
            case 'ZERO':
                this.pad = this.zeroPad.bind(this);
                this.unpad = this.noPad.bind(this);
                break;
            case 'BIT':
                this.pad = this.bitPad.bind(this);
                this.unpad = this.bitUnpad.bind(this);
                break;
            case 'RANDOM':
                this.pad = this.randomPad.bind(this);
                this.unpad = this.noPad.bind(this);
                break;
            default:
                throw new NotSupportedError('Padding mode ' + padding + ' not supported');
        }

        if (!this.generateKey)
            this.generateKey = this.generateKeyDefault.bind(this);

        // Bind all methods
        this.keySchedule128 = this.keySchedule128.bind(this);
        this.process128 = this.process128.bind(this);
        this.round = this.round.bind(this);
        this.process89 = this.process89.bind(this);
        this.process15 = this.process15.bind(this);
        this.keySchedule89 = this.keySchedule89.bind(this);
        this.keySchedule15 = this.keySchedule15.bind(this);
        this.keyScheduleRC2 = this.keyScheduleRC2.bind(this);
        this.processRC2 = this.processRC2.bind(this);
        this.encryptECB = this.encryptECB.bind(this);
        this.decryptECB = this.decryptECB.bind(this);
        this.encryptCFB = this.encryptCFB.bind(this);
        this.decryptCFB = this.decryptCFB.bind(this);
        this.processOFB = this.processOFB.bind(this);
        this.processCTR89 = this.processCTR89.bind(this);
        this.processCTR15 = this.processCTR15.bind(this);
        this.encryptCBC = this.encryptCBC.bind(this);
        this.decryptCBC = this.decryptCBC.bind(this);
        this.generateKeyDefault = this.generateKeyDefault.bind(this);
        this.processMAC89 = this.processMAC89.bind(this);
        this.processKeyMAC15 = this.processKeyMAC15.bind(this);
        this.processMAC15 = this.processMAC15.bind(this);
        this.signMAC = this.signMAC.bind(this);
        this.verifyMAC = this.verifyMAC.bind(this);
        this.wrapKeyGOST = this.wrapKeyGOST.bind(this);
        this.unwrapKeyGOST = this.unwrapKeyGOST.bind(this);
        this.diversifyKEK = this.diversifyKEK.bind(this);
        this.wrapKeyCP = this.wrapKeyCP.bind(this);
        this.unwrapKeyCP = this.unwrapKeyCP.bind(this);
        this.packKeySC = this.packKeySC.bind(this);
        this.unpackKeySC = this.unpackKeySC.bind(this);
        this.verifyMACSC = this.verifyMACSC.bind(this);
        this.wrapKeySC = this.wrapKeySC.bind(this);
        this.unwrapKeySC = this.unwrapKeySC.bind(this);
        this.generateWrappingKeySC = this.generateWrappingKeySC.bind(this);
        this.maskKey = this.maskKey.bind(this);
        this.wrapKeyMask = this.wrapKeyMask.bind(this);
        this.unwrapKeyMask = this.unwrapKeyMask.bind(this);
        this.keyMeshingCP = this.keyMeshingCP.bind(this);
        this.noKeyMeshing = this.noKeyMeshing.bind(this);
        this.noPad = this.noPad.bind(this);
        this.pkcs5Pad = this.pkcs5Pad.bind(this);
        this.pkcs5Unpad = this.pkcs5Unpad.bind(this);
        this.zeroPad = this.zeroPad.bind(this);
        this.bitPad = this.bitPad.bind(this);
        this.bitUnpad = this.bitUnpad.bind(this);
        this.randomPad = this.randomPad.bind(this);
    }


    keySchedule128(k: any): Uint8Array {
        const keys = new Uint8Array(160), c = new Uint8Array(16);
        keys.set(byteArray(k));
        for (let j = 0; j < 4; j++) {
            const j0 = 32 * j, j1 = 32 * (j + 1);
            keys.set(new Uint8Array(keys.buffer, j0, 32), j1);
            for (let i = 1; i < 9; i++) {
                funcC(j * 8 + i, c);
                funcF(new Uint8Array(keys.buffer, j1, 16),
                        new Uint8Array(keys.buffer, j1 + 16, 16), c);
            }
        }
        return keys;
    }

    process128(k: any, d: any, ofs?: number, e?: any): void {
        ofs = ofs || d.byteOffset;
        const r = new Uint8Array(d.buffer, ofs, 16);
        if (e) {
            for (let i = 0; i < 9; i++)
                funcReverseLSX(r, new Uint8Array(k.buffer, (9 - i) * 16, 16));

            funcX(r, new Uint8Array(k.buffer, 0, 16));
        } else {
            for (let i = 0; i < 9; i++)
                funcLSX(r, new Uint8Array(k.buffer, 16 * i, 16));

            funcX(r, new Uint8Array(k.buffer, 16 * 9, 16));
        }
    }

    round(S: number[], m: Int32Array, k: number): void {
        let cm = (m[0] + k) & 0xffffffff;

        let om = S[  0 + ((cm >> (0 * 4)) & 0xF)] << (0 * 4);
        om |= S[ 16 + ((cm >> (1 * 4)) & 0xF)] << (1 * 4);
        om |= S[ 32 + ((cm >> (2 * 4)) & 0xF)] << (2 * 4);
        om |= S[ 48 + ((cm >> (3 * 4)) & 0xF)] << (3 * 4);
        om |= S[ 64 + ((cm >> (4 * 4)) & 0xF)] << (4 * 4);
        om |= S[ 80 + ((cm >> (5 * 4)) & 0xF)] << (5 * 4);
        om |= S[ 96 + ((cm >> (6 * 4)) & 0xF)] << (6 * 4);
        om |= S[112 + ((cm >> (7 * 4)) & 0xF)] << (7 * 4);
        cm = om << 11 | om >>> (32 - 11);

        cm ^= m[1];
        m[1] = m[0];
        m[0] = cm;
    }

    process89(k: Int32Array, d: any, ofs?: number): void {
        ofs = ofs || d.byteOffset;
        const s = this.sBox,
                m = new Int32Array(d.buffer, ofs, 2);

        for (let i = 0; i < 32; i++)
            this.round(s, m, k[i]);

        const r = m[0];
        m[0] = m[1];
        m[1] = r;
    }

    process15(k: Int32Array, d: any, ofs?: number): void {
        ofs = ofs || d.byteOffset;
        const s = this.sBox,
                m = new Int32Array(d.buffer, ofs, 2);
        let r = swap32(m[0]);
        m[0] = swap32(m[1]);
        m[1] = r;

        for (let i = 0; i < 32; i++)
            this.round(s, m, k[i]);

        m[0] = swap32(m[0]);
        m[1] = swap32(m[1]);
    }

    keySchedule89(k: any, e?: any): Int32Array {
        const sch = new Int32Array(32),
                key = new Int32Array(getBuffer(k));

        for (let i = 0; i < 8; i++)
            sch[i] = key[i];

        if (e) {
            for (let i = 0; i < 8; i++)
                sch[i + 8] = sch[7 - i];

            for (let i = 0; i < 8; i++)
                sch[i + 16] = sch[7 - i];
        } else {
            for (let i = 0; i < 8; i++)
                sch[i + 8] = sch[i];

            for (let i = 0; i < 8; i++)
                sch[i + 16] = sch[i];
        }

        for (let i = 0; i < 8; i++)
            sch[i + 24] = sch[7 - i];

        return sch;
    }

    keySchedule15(k: any, e?: any): Int32Array {
        const sch = new Int32Array(32),
                key = new Int32Array(getBuffer(k));

        for (let i = 0; i < 8; i++)
            sch[i] = swap32(key[i]);

        if (e) {
            for (let i = 0; i < 8; i++)
                sch[i + 8] = sch[7 - i];

            for (let i = 0; i < 8; i++)
                sch[i + 16] = sch[7 - i];
        } else {
            for (let i = 0; i < 8; i++)
                sch[i + 8] = sch[i];

            for (let i = 0; i < 8; i++)
                sch[i + 16] = sch[i];
        }

        for (let i = 0; i < 8; i++)
            sch[i + 24] = sch[7 - i];

        return sch;
    }

    keyScheduleRC2(k: any): Uint16Array {
        const key = new Uint8Array(getBuffer(k)),
                T = Math.min(key.length, 128),
                T1 = this.effectiveLength,
                T8 = Math.floor((T1 + 7) / 8),
                TM = 0xff % Math.pow(2, 8 + T1 - 8 * T8);

        const L = new Uint8Array(128), K = new Uint16Array(L.buffer);
        for (let i = 0; i < T; i++)
            L[i] = key[i];
        for (let i = T; i < 128; i++)
            L[i] = PITABLE[(L[i - 1] + L[i - T]) % 256];
        L[128 - T8] = PITABLE[L[128 - T8] & TM];
        for (let i = 127 - T8; i >= 0; --i)
            L[i] = PITABLE[L[i + 1] ^ L[i + T8]];
        return K;
    }

    processRC2(k: any, d: any, ofs?: number, e?: any): void {
        const R = new Uint16Array(d.buffer, ofs || d.byteOffset, 4);
        const K = k;
        let j = e ? 63 : 0;
        const s = new Uint16Array([1, 2, 3, 5]);

        const rol = (R: number, s: number) => (R << s | R >>> (16 - s)) & 0xffff;
        const ror = (R: number, s: number) => (R >>> s | R << (16 - s)) & 0xffff;

        const mix = (i: number) => {
            if (e) {
                R[i] = ror(R[i], s[i]);
                R[i] = R[i] - K[j] - (R[(i + 3) % 4] & R[(i + 2) % 4]) - ((~R[(i + 3) % 4]) & R[(i + 1) % 4]);
                j = j - 1;
            } else {
                R[i] = R[i] + K[j] + (R[(i + 3) % 4] & R[(i + 2) % 4]) + ((~R[(i + 3) % 4]) & R[(i + 1) % 4]);
                j = j + 1;
                R[i] = rol(R[i], s[i]);
            }
        };

        const mash = (i: number) => {
            if (e) {
                R[i] = R[i] - K[R[(i + 3) % 4] & 63];
            } else {
                R[i] = R[i] + K[R[(i + 3) % 4] & 63];
            }
        };

        const perform = (method: (i: number) => void, count: number = 1) => {
            for (let j = 0; j < count; j++) {
                if (e) {
                    for (let i = 3; i >= 0; --i)
                        method(i);
                } else {
                    for (let i = 0; i < 4; i++)
                        method(i);
                }
            }
        };

        perform(mix, 5);
        perform(mash);
        perform(mix, 6);
        perform(mash);
        perform(mix, 5);
    }

    encryptECB(k: any, d: any): ArrayBuffer {
        const p = this.pad(byteArray(d)),
                n = this.blockSize,
                b = p.byteLength / n,
                key = this.keySchedule(k);

        for (let i = 0; i < b; i++)
            this.process(key, p, n * i);

        return p.buffer;
    }

    decryptECB(k: any, d: any): ArrayBuffer {
        const p = cloneArray(d),
                n = this.blockSize,
                b = p.byteLength / n,
                key = this.keySchedule(k, 1);

        for (let i = 0; i < b; i++)
            this.process(key, p, n * i, 1);

        return this.unpad(p).buffer;
    }

    encryptCFB(k: any, d: any, iv: any): ArrayBuffer {
        let s = new Uint8Array(iv || this.iv),
                c = cloneArray(d);
        const m = s.length,
                t = new Uint8Array(m),
                b = this.shiftBits >> 3,
                cb = c.length, r = cb % b, q = (cb - r) / b;
        let key = this.keySchedule(k);

        for (let i = 0; i < q; i++) {

            for (let j = 0; j < m; j++)
                t[j] = s[j];

            this.process(key, s);

            for (let j = 0; j < b; j++)
                c[i * b + j] ^= s[j];

            for (let j = 0; j < m - b; j++)
                s[j] = t[b + j];

            for (let j = 0; j < b; j++)
                s[m - b + j] = c[i * b + j];

            k = this.keyMeshing(k, s, i, key);
        }

        if (r > 0) {
            this.process(key, s);

            for (let i = 0; i < r; i++)
                c[q * b + i] ^= s[i];
        }
        return c.buffer;
    }

    decryptCFB(k: any, d: any, iv: any): ArrayBuffer {
        let s = new Uint8Array(iv || this.iv),
                c = cloneArray(d);
        const m = s.length,
                t = new Uint8Array(m),
                b = this.shiftBits >> 3,
                cb = c.length, r = cb % b, q = (cb - r) / b;
        let key = this.keySchedule(k);

        for (let i = 0; i < q; i++) {

            for (let j = 0; j < m; j++)
                t[j] = s[j];

            this.process(key, s);

            for (let j = 0; j < b; j++) {
                t[j] = c[i * b + j];
                c[i * b + j] ^= s[j];
            }

            for (let j = 0; j < m - b; j++)
                s[j] = t[b + j];

            for (let j = 0; j < b; j++)
                s[m - b + j] = t[j];

            k = this.keyMeshing(k, s, i, key);
        }

        if (r > 0) {
            this.process(key, s);

            for (let i = 0; i < r; i++)
                c[q * b + i] ^= s[i];
        }
        return c.buffer;
    }

    processOFB(k: any, d: any, iv: any): ArrayBuffer {
        let s = new Uint8Array(iv || this.iv),
                c = cloneArray(d);
        const m = s.length,
                t = new Uint8Array(m),
                b = this.shiftBits >> 3,
                p = new Uint8Array(b),
                cb = c.length, r = cb % b, q = (cb - r) / b;
        let key = this.keySchedule(k);

        for (let i = 0; i < q; i++) {

            for (let j = 0; j < m; j++)
                t[j] = s[j];

            this.process(key, s);

            for (let j = 0; j < b; j++)
                p[j] = s[j];

            for (let j = 0; j < b; j++)
                c[i * b + j] ^= s[j];

            for (let j = 0; j < m - b; j++)
                s[j] = t[b + j];

            for (let j = 0; j < b; j++)
                s[m - b + j] = p[j];

            k = this.keyMeshing(k, s, i, key);
        }

        if (r > 0) {
            this.process(key, s);

            for (let i = 0; i < r; i++)
                c[q * b + i] ^= s[i];
        }
        return c.buffer;
    }

    processCTR89(k: any, d: any, iv: any): ArrayBuffer {
        const s = new Uint8Array(iv || this.iv),
                c = cloneArray(d),
                b = this.blockSize,
                t = new Int8Array(b),
                cb = c.length, r = cb % b, q = (cb - r) / b;
        let key = this.keySchedule(k);
        const syn = new Int32Array(s.buffer);

        this.process(key, s);

        for (let i = 0; i < q; i++) {
            syn[0] = (syn[0] + 0x1010101) & 0xffffffff;
            const tmp = unsigned(syn[1]) + 0x1010104;
            syn[1] = signed(tmp < 0x100000000 ? tmp : tmp - 0xffffffff);

            for (let j = 0; j < b; j++)
                t[j] = s[j];

            this.process(key, syn);

            for (let j = 0; j < b; j++)
                c[i * b + j] ^= s[j];

            for (let j = 0; j < b; j++)
                s[j] = t[j];

            k = this.keyMeshing(k, s, i, key);
        }
        if (r > 0) {
            syn[0] = (syn[0] + 0x1010101) & 0xffffffff;
            const tmp = unsigned(syn[1]) + 0x1010104;
            syn[1] = signed(tmp < 0x100000000 ? tmp : tmp - 0xffffffff);

            this.process(key, syn);

            for (let i = 0; i < r; i++)
                c[q * b + i] ^= s[i];
        }
        return c.buffer;
    }

    processCTR15(k: any, d: any, iv: any): ArrayBuffer {
        const c = cloneArray(d),
                n = this.blockSize,
                b = this.shiftBits >> 3,
                cb = c.length, r = cb % b, q = (cb - r) / b,
                s = new Uint8Array(n),
                t = new Int32Array(n);
        let key = this.keySchedule(k);

        s.set(iv || this.iv);
        for (let i = 0; i < q; i++) {

            for (let j = 0; j < n; j++)
                t[j] = s[j];

            this.process(key, s);

            for (let j = 0; j < b; j++)
                c[b * i + j] ^= s[j];

            for (let j = 0; j < n; j++)
                (s as any)[j] = t[j];

            for (let j = n - 1; j >= 0; --j) {
                if (s[j] > 0xfe) {
                    s[j] -= 0xfe;
                } else {
                    s[j]++;
                    break;
                }
            }
        }

        if (r > 0) {
            this.process(key, s);
            for (let j = 0; j < r; j++)
                c[b * q + j] ^= s[j];
        }

        return c.buffer;
    }

    encryptCBC(k: any, d: any, iv: any): ArrayBuffer {
        const s = new Uint8Array(iv || this.iv),
                n = this.blockSize,
                m = s.length,
                c = this.pad(byteArray(d));
        let key = this.keySchedule(k);

        for (let i = 0, b = c.length / n; i < b; i++) {

            for (let j = 0; j < n; j++)
                s[j] ^= c[i * n + j];

            this.process(key, s);

            for (let j = 0; j < n; j++)
                c[i * n + j] = s[j];

            if (m !== n) {
                for (let j = 0; j < m - n; j++)
                    s[j] = s[n + j];

                for (let j = 0; j < n; j++)
                    s[j + m - n] = c[i * n + j];
            }

            k = this.keyMeshing(k, s, i, key);
        }

        return c.buffer;
    }

    decryptCBC(k: any, d: any, iv: any): ArrayBuffer {
        const s = new Uint8Array(iv || this.iv),
                n = this.blockSize,
                m = s.length,
                c = cloneArray(d),
                next = new Uint8Array(n);
        let key = this.keySchedule(k, 1);

        for (let i = 0, b = c.length / n; i < b; i++) {

            for (let j = 0; j < n; j++)
                next[j] = c[i * n + j];

            this.process(key, c, i * n, 1);

            for (let j = 0; j < n; j++)
                c[i * n + j] ^= s[j];

            if (m !== n) {
                for (let j = 0; j < m - n; j++)
                    s[j] = s[n + j];
            }

            for (let j = 0; j < n; j++)
                s[j + m - n] = next[j];

            k = this.keyMeshing(k, s, i, key, 1);
        }

        return this.unpad(c).buffer;
    }

    generateKeyDefault(): ArrayBuffer {
        const k = new Uint8Array(this.keySize);
        randomSeed(k);
        return k.buffer;
    }

    processMAC89(key: Int32Array, s: Uint8Array, d: any): void {
        const c = this.zeroPad(byteArray(d)),
                n = this.blockSize,
                q = c.length / n,
                sBox = this.sBox,
                sum = new Int32Array(s.buffer);

        for (let i = 0; i < q; i++) {

            for (let j = 0; j < n; j++)
                s[j] ^= c[i * n + j];

            for (let j = 0; j < 16; j++) // 1-16 steps
                this.round(sBox, sum, key[j]);
        }
    }

    processKeyMAC15(s: Uint8Array): void {
        let t = 0;
        const n = s.length;
        for (let i = n - 1; i >= 0; --i) {
            const t1 = s[i] >>> 7;
            s[i] = (s[i] << 1) & 0xff | t;
            t = t1;
        }
        if (t !== 0) {
            if (n === 16)
                s[15] ^= 0x87;
            else
                s[7] ^= 0x1b;
        }
    }

    processMAC15(key: any, s: Uint8Array, d: any): void {
        const n = this.blockSize;
        let c = byteArray(d);
        const r = new Uint8Array(n);
        // R
        this.process(key, r);
        // K1
        this.processKeyMAC15(r);
        if (d.byteLength % n !== 0) {
            c = this.bitPad(byteArray(d));
            // K2
            this.processKeyMAC15(r);
        }

        for (let i = 0, q = c.length / n; i < q; i++) {

            for (let j = 0; j < n; j++)
                s[j] ^= c[i * n + j];

            if (i === q - 1) {// Last block
                for (let j = 0; j < n; j++)
                    s[j] ^= r[j];
            }

            this.process(key, s);
        }
    }

    signMAC(k: any, d: any, iv: any): ArrayBuffer {
        const key = this.keySchedule(k),
                s = new Uint8Array(iv || this.iv),
                m = Math.ceil(this.macLength >> 3) || this.blockSize >> 1;

        this.processMAC(key, s, d);

        const mac = new Uint8Array(m); // mac size
        mac.set(new Uint8Array(s.buffer, 0, m));
        return mac.buffer;
    }

    verifyMAC(k: any, m: any, d: any, iv: any): boolean {
        const mac = new Uint8Array((this as any).signMAC(k, d, iv)),
                test = byteArray(m);
        if (mac.length !== test.length)
            return false;
        for (let i = 0, n = mac.length; i < n; i++)
            if (mac[i] !== test[i])
                return false;
        return true;
    }

    wrapKeyGOST(kek: any, cek: any): ArrayBuffer {
        const n = this.blockSize, k = this.keySize, len = k + (n >> 1);
        if (!this.ukm) 
            throw new DataError('UKM must be defined');
        const ukm = new Uint8Array(this.ukm);
        const mac = this.signMAC(kek, cek, ukm);
        const enc = this.encryptECB(kek, cek);
        const r = new Uint8Array(len);
        r.set(new Uint8Array(enc), 0);
        r.set(new Uint8Array(mac), k);
        return r.buffer;
    }

    unwrapKeyGOST(kek: any, data: any): ArrayBuffer {
        const n = this.blockSize, k = this.keySize, len = k + (n >> 1);
        const d = getBuffer(data);
        if (d.byteLength !== len)
            throw new DataError('Wrapping key size must be ' + len + ' bytes');
        if (!this.ukm)
            throw new DataError('UKM must be defined');
        const ukm = new Uint8Array(this.ukm),
                enc = new Uint8Array(d, 0, k),
                mac = new Uint8Array(d, k, n >> 1);
        const cek = this.decryptECB(kek, enc);
        const check = this.verifyMAC(kek, mac, cek, ukm);
        if (!check)
            throw new DataError('Error verify MAC of wrapping key');
        return cek;
    }

    diversifyKEK(kek: any, ukm: Uint8Array): Int32Array {
        const n = this.blockSize;
        let k = intArray(kek);
        const a: number[][] = [];
        for (let i = 0; i < n; i++) {
            a[i] = [];
            for (let j = 0; j < 8; j++) {
                a[i][j] = (ukm[i] >>> j) & 0x1;
            }
        }
        for (let i = 0; i < n; i++) {
            const s = new Int32Array(2);
            for (let j = 0; j < 8; j++) {
                if (a[i][j])
                    s[0] = (s[0] + k[j]) & 0xffffffff;
                else
                    s[1] = (s[1] + k[j]) & 0xffffffff;
            }
            const iv = new Uint8Array(s.buffer);
            k = new Int32Array(this.encryptCFB(k, k, iv));
        }
        return k;
    }

    wrapKeyCP(kek: any, cek: any): ArrayBuffer {
        const n = this.blockSize, k = this.keySize, len = k + (n >> 1);
        if (!this.ukm) 
            throw new DataError('UKM must be defined');
        const ukm = new Uint8Array(this.ukm);
        const dek = this.diversifyKEK(kek, ukm);
        const mac = this.signMAC(dek, cek, ukm);
        const enc = this.encryptECB(dek, cek);
        const r = new Uint8Array(len);
        r.set(new Uint8Array(enc), 0);
        r.set(new Uint8Array(mac), k);
        return r.buffer;
    }

    unwrapKeyCP(kek: any, data: any): ArrayBuffer {
        const n = this.blockSize, k = this.keySize, len = k + (n >> 1);
        const d = getBuffer(data);
        if (d.byteLength !== len)
            throw new DataError('Wrapping key size must be ' + len + ' bytes');
        if (!this.ukm)
            throw new DataError('UKM must be defined');
        const ukm = new Uint8Array(this.ukm),
                enc = new Uint8Array(d, 0, k),
                mac = new Uint8Array(d, k, n >> 1);
        const dek = this.diversifyKEK(kek, ukm);
        const cek = this.decryptECB(dek, enc);
        const check = this.verifyMAC(dek, mac, cek, ukm);
        if (!check)
            throw new DataError('Error verify MAC of wrapping key');
        return cek;
    }

    packKeySC(unpacked: any, ukm?: any): ArrayBuffer {
        const m = this.blockSize >> 1, k = this.keySize;
        let mcount = 8;
        const key = new Uint8Array(getBuffer(unpacked));
        if (key.byteLength !== k)
            throw new DataError('Wrong cleartext size ' + key.byteLength + ' bytes');
        ukm = ukm || this.ukm;
        if (ukm) {
            ukm = new Uint8Array(getBuffer(ukm));
            if (ukm.byteLength > 0 && ukm.byteLength % k === 0)
                mcount = ukm.byteLength / k + 1;
            else
                throw new DataError('Wrong rand size ' + ukm.byteLength + ' bytes');
        } else
            randomSeed(ukm = new Uint8Array((mcount - 1) * k));
        const d = new Uint8Array(mcount * k + m + 2), b = d.buffer;
        const zero32 = new Uint8Array(k);
        const mac = this.signMAC(key, zero32, null);
        d[0] = 0x22; // Magic code
        d[1] = mcount; // Count of masks
        d.set(new Uint8Array(mac), 2);
        d.set(ukm, k + m + 2);
        for (let i = 1; i < mcount; i++) {
            const mask = new Uint8Array(b, 2 + m + k * i);
            for (let j = 0; j < k; j++)
                key[j] ^= mask[j];
        }
        d.set(key, m + 2);
        return d.buffer;
    }

    unpackKeySC(packed: any): Uint8Array {
        const m = this.blockSize >> 1, k = this.keySize;
        const b = getBuffer(packed);
        const magic = new Uint8Array(b, 0, 1)[0];
        if (magic !== 0x22)
            throw new DataError('Invalid magic number');
        const mcount = new Uint8Array(b, 1, 1)[0];
        const mac = new Uint8Array(b, 2, m);
        const key = new Uint8Array(k);
        for (let i = 0; i < mcount; i++) {
            const mask = new Uint8Array(b, 2 + m + k * i, k);
            for (let j = 0; j < k; j++)
                key[j] ^= mask[j];
        }
        const test = this.verifyMACSC(key, mac, () => new Uint8Array(k));
        if (!test)
            throw new DataError('Invalid main key MAC');
        return key;
    }

    verifyMACSC(key: Uint8Array, mac: Uint8Array, dataCallable: () => Uint8Array): boolean {
        const names = ['default', 'E-A', 'E-B', 'E-C', 'E-D', 'E-SC'];
        for (let i = 0, n = names.length; i < n; i++) {
            if (typeof sBoxes[names[i]] !== 'undefined') {
                this.sBox = sBoxes[names[i]];
            }
            if (this.verifyMAC(key, mac, dataCallable.call(this), null)) {
                return true;
            }
        }
        return false;
    }

    wrapKeySC(kek: any, cek: any): ArrayBuffer {
        const m = this.blockSize >> 1, n = this.keySize;
        let k = getBuffer(kek);
        const c = getBuffer(cek);
        if (k.byteLength !== n)
            k = getBuffer(this.unpackKeySC(k));
        const enc = this.encryptECB(k, c);
        const mac = this.signMAC(k, c, null);
        const d = new Uint8Array(m + n);
        d.set(new Uint8Array(enc), 0);
        d.set(new Uint8Array(mac), n);
        return d.buffer;
    }

    unwrapKeySC(kek: any, cek: any): ArrayBuffer {
        const m = this.blockSize >> 1, n = new Uint8Array(getBuffer(cek)).length - m;
        let k = getBuffer(kek);
        const c = getBuffer(cek);
        if (k.byteLength !== this.keySize)
            k = getBuffer(this.unpackKeySC(k));
        const enc = new Uint8Array(c, 0, n);
        const mac = new Uint8Array(c, n, m);

        let d: any;
        const test = this.verifyMACSC(new Uint8Array(k), mac, () => {
            d = this.decryptECB(k, enc);
            return new Uint8Array(d);
        });
        if (!test)
            throw new DataError('Invalid key MAC');

        return d;
    }

    generateWrappingKeySC(): ArrayBuffer {
        return this.packKeySC(this.generateKeyDefault());
    }

    maskKey(mask: any, key: any, inverse: boolean, keySize: number): ArrayBuffer {
        const k = keySize / 4, 
                m32 = new Int32Array(getBuffer(mask)),
                k32 = new Int32Array(getBuffer(key)), 
                r32 = new Int32Array(k);
        if (inverse)
            for (let i = 0; i < k; i++) 
                r32[i] = (k32[i] + m32[i]) & 0xffffffff;
        else
            for (let i = 0; i < k; i++) 
                r32[i] = (k32[i] - m32[i]) & 0xffffffff;
        return r32.buffer;
    }

    wrapKeyMask(mask: any, key: any): ArrayBuffer {
        return this.maskKey(mask, key, (this as any).procreator === 'VN', this.keySize);
    }

    unwrapKeyMask(mask: any, key: any): ArrayBuffer {
        return this.maskKey(mask, key, (this as any).procreator !== 'VN', this.keySize);
    }
    
    keyMeshingCP(k: any, s: Uint8Array, i: number, key: Int32Array, e?: any): any {
        if ((i + 1) * this.blockSize % 1024 === 0) {
            k = this.decryptECB(k, C);
            s.set(new Uint8Array(this.encryptECB(k, s)));
            key.set(this.keySchedule(k, e));
        }
        return k;
    }

    noKeyMeshing(k: any): any {
        return k;
    }

    noPad(d: Uint8Array): Uint8Array {
        return new Uint8Array(d);
    }

    pkcs5Pad(d: Uint8Array): Uint8Array {
        const n = d.byteLength,
                nb = this.blockSize,
                q = nb - n % nb,
                m = Math.ceil((n + 1) / nb) * nb,
                r = new Uint8Array(m);
        r.set(d);
        for (let i = n; i < m; i++)
            r[i] = q;
        return r;
    }

    pkcs5Unpad(d: Uint8Array): Uint8Array {
        const m = d.byteLength,
                nb = this.blockSize,
                q = d[m - 1],
                n = m - q;
        if (q > nb)
            throw new DataError('Invalid padding');
        const r = new Uint8Array(n);
        if (n > 0)
            r.set(new Uint8Array(d.buffer, 0, n));
        return r;
    }

    zeroPad(d: Uint8Array): Uint8Array {
        const n = d.byteLength,
                nb = this.blockSize,
                m = Math.ceil(n / nb) * nb,
                r = new Uint8Array(m);
        r.set(d);
        for (let i = n; i < m; i++)
            r[i] = 0;
        return r;
    }

    bitPad(d: Uint8Array): Uint8Array {
        const n = d.byteLength,
                nb = this.blockSize,
                m = Math.ceil((n + 1) / nb) * nb,
                r = new Uint8Array(m);
        r.set(d);
        r[n] = 1;
        for (let i = n + 1; i < m; i++)
            r[i] = 0;
        return r;
    }

    bitUnpad(d: Uint8Array): Uint8Array {
        const m = d.byteLength;
        let n = m;
        while (n > 1 && d[n - 1] === 0)
            n--;
        if (d[n - 1] !== 1)
            throw new DataError('Invalid padding');
        n--;
        const r = new Uint8Array(n);
        if (n > 0)
            r.set(new Uint8Array(d.buffer, 0, n));
        return r;
    }

    randomPad(d: Uint8Array): Uint8Array {
        const n = d.byteLength,
                nb = this.blockSize,
                q = nb - n % nb,
                m = Math.ceil(n / nb) * nb,
                r = new Uint8Array(m), e = new Uint8Array(r.buffer, n, q);
        r.set(d);
        randomSeed(e);
        return r;
    }
}
