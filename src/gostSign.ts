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
 * Used library JSBN http://www-cs-students.stanford.edu/~tjw/jsbn/
 * Copyright (c) 2003-2005  Tom Wu (tjw@cs.Stanford.EDU)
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
import { GostDigest } from './gostDigest';

const root: any = typeof self !== 'undefined' ? self : global;
const rootCrypto = root.crypto || root.msCrypto;
const CryptoOperationData = root.ArrayBuffer;

const OperationError = root.OperationError || Error;
const DataError = root.DataError || Error;
const NotSupportedError = root.NotSupportedError || Error;

// Random seed
function getSeed(length: number): ArrayBuffer {
    const randomSource = new GostRandom();
    if (randomSource.getRandomValues) {
        const d = new Uint8Array(Math.ceil(length / 8));
        randomSource.getRandomValues(d);
        return d.buffer;
    } else
        throw new NotSupportedError('Random generator not found');
}

// Predefined named curve collection
const ECGostParams: Record<string, any> = {
    'S-256-TEST': {
        a: 7,
        b: '0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E',
        p: '0x8000000000000000000000000000000000000000000000000000000000000431',
        q: '0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3',
        x: 2,
        y: '0x8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8'
    },
    'S-256-A': {
        a: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94',
        b: 166,
        p: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97',
        q: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893',
        x: 1,
        y: '0x8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14'
    },
    'S-256-B': {
        a: '0x8000000000000000000000000000000000000000000000000000000000000C96',
        b: '0x3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B',
        p: '0x8000000000000000000000000000000000000000000000000000000000000C99',
        q: '0x800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F',
        x: 1,
        y: '0x3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC'
    },
    'S-256-C': {
        a: '0x9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D7598',
        b: 32858,
        p: '0x9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B',
        q: '0x9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9',
        x: 0,
        y: '0x41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67'
    },
    'P-256': {
        p: '0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF',
        a: '0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC',
        b: '0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B',
        x: '0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296',
        y: '0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5',
        q: '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551'
    },
    'T-512-TEST': {
        a: 7,
        b: '0x1CFF0806A31116DA29D8CFA54E57EB748BC5F377E49400FDD788B649ECA1AC4361834013B2AD7322480A89CA58E0CF74BC9E540C2ADD6897FAD0A3084F302ADC',
        p: '0x4531ACD1FE0023C7550D267B6B2FEE80922B14B2FFB90F04D4EB7C09B5D2D15DF1D852741AF4704A0458047E80E4546D35B8336FAC224DD81664BBF528BE6373',
        q: '0x4531ACD1FE0023C7550D267B6B2FEE80922B14B2FFB90F04D4EB7C09B5D2D15DA82F2D7ECB1DBAC719905C5EECC423F1D86E25EDBE23C595D644AAF187E6E6DF',
        x: '0x24D19CC64572EE30F396BF6EBBFD7A6C5213B3B3D7057CC825F91093A68CD762FD60611262CD838DC6B60AA7EEE804E28BC849977FAC33B4B530F1B120248A9A',
        y: '0x2BB312A43BD2CE6E0D020613C857ACDDCFBF061E91E5F2C3F32447C259F39B2C83AB156D77F1496BF7EB3351E1EE4E43DC1A18B91B24640B6DBB92CB1ADD371E'
    },
    'T-512-A': {
        p: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7',
        a: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4',
        b: '0xE8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760',
        q: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275',
        x: 3,
        y: '0x7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4'
    },
    'T-512-B': {
        p: '0x8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006F',
        a: '0x8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006C',
        b: '0x687D1B459DC841457E3E06CF6F5E2517B97C7D614AF138BCBF85DC806C4B289F3E965D2DB1416D217F8B276FAD1AB69C50F78BEE1FA3106EFB8CCBC7C5140116',
        q: '0x800000000000000000000000000000000000000000000000000000000000000149A1EC142565A545ACFDB77BD9D40CFA8B996712101BEA0EC6346C54374F25BD',
        x: 2,
        y: '0x1A8F7EDA389B094C2C071E3647A8940F3C123B697578C213BE6DD9E6C8EC7335DCB228FD1EDF4A39152CBCAAF8C0398828041055F94CEEEC7E21340780FE41BD'
    }
};
ECGostParams['X-256-A'] = ECGostParams['S-256-A'];
ECGostParams['X-256-B'] = ECGostParams['S-256-C'];
ECGostParams['T-256-TEST'] = ECGostParams['S-256-TEST'];
ECGostParams['T-256-A'] = ECGostParams['S-256-A'];
ECGostParams['T-256-B'] = ECGostParams['S-256-B'];
ECGostParams['T-256-C'] = ECGostParams['S-256-C'];


const GostParams: Record<string, any> = {
    'S-TEST': {
        modulusLength: 512, // bit length of p (512 or 1024 bits)
        p: '0xEE8172AE8996608FB69359B89EB82A69854510E2977A4D63BC97322CE5DC3386EA0A12B343E9190F23177539845839786BB0C345D165976EF2195EC9B1C379E3',
        q: '0x98915E7EC8265EDFCDA31E88F24809DDB064BDC7285DD50D7289F0AC6F49DD2D',
        a: '0x9e96031500c8774a869582d4afde2127afad2538b4b6270a6f7c8837b50d50f206755984a49e509304d648be2ab5aab18ebe2cd46ac3d8495b142aa6ce23e21c'
    },
    'S-A': {
        modulusLength: 1024,
        p: '0xB4E25EFB018E3C8B87505E2A67553C5EDC56C2914B7E4F89D23F03F03377E70A2903489DD60E78418D3D851EDB5317C4871E40B04228C3B7902963C4B7D85D52B9AA88F2AFDBEB28DA8869D6DF846A1D98924E925561BD69300B9DDD05D247B5922D967CBB02671881C57D10E5EF72D3E6DAD4223DC82AA1F7D0294651A480DF',
        q: '0x972432A437178B30BD96195B773789AB2FFF15594B176DD175B63256EE5AF2CF',
        a: '0x8FD36731237654BBE41F5F1F8453E71CA414FFC22C25D915309E5D2E62A2A26C7111F3FC79568DAFA028042FE1A52A0489805C0DE9A1A469C844C7CABBEE625C3078888C1D85EEA883F1AD5BC4E6776E8E1A0750912DF64F79956499F1E182475B0B60E2632ADCD8CF94E9C54FD1F3B109D81F00BF2AB8CB862ADF7D40B9369A'
    },
    'S-B': {
        modulusLength: 1024,
        p: '0xC6971FC57524B30C9018C5E621DE15499736854F56A6F8AEE65A7A404632B1BCF0349FFCAFCB0A103177971FC1612ADCDB8C8CC938C70225C8FD12AFF01B1D064E0AD6FDE6AB9159166CB9F2FC171D92F0CC7B6A6B2CD7FA342ACBE2C9315A42D576B1ECCE77A963157F3D0BD96A8EB0B0F3502AD238101B05116334F1E5B7AB',
        q: '0xB09D634C10899CD7D4C3A7657403E05810B07C61A688BAB2C37F475E308B0607',
        a: '0x3D26B467D94A3FFC9D71BF8DB8934084137264F3C2E9EB16DCA214B8BC7C872485336744934FD2EF5943F9ED0B745B90AA3EC8D70CDC91682478B664A2E1F8FB56CEF2972FEE7EDB084AF746419B854FAD02CC3E3646FF2E1A18DD4BEB3C44F7F2745588029649674546CC9187C207FB8F2CECE8E2293F68395C4704AF04BAB5'
    },
    'S-C': {
        modulusLength: 1024,
        p: '0x9D88E6D7FE3313BD2E745C7CDD2AB9EE4AF3C8899E847DE74A33783EA68BC30588BA1F738C6AAF8AB350531F1854C3837CC3C860FFD7E2E106C3F63B3D8A4C034CE73942A6C3D585B599CF695ED7A3C4A93B2B947B7157BB1A1C043AB41EC8566C6145E938A611906DE0D32E562494569D7E999A0DDA5C879BDD91FE124DF1E9',
        q: '0xFADD197ABD19A1B4653EECF7ECA4D6A22B1F7F893B641F901641FBB555354FAF',
        a: '0x7447ED7156310599070B12609947A5C8C8A8625CF1CF252B407B331F93D639DDD1BA392656DECA992DD035354329A1E95A6E32D6F47882D960B8F10ACAFF796D13CD9611F853DAB6D2623483E46788708493937A1A29442598AEC2E0742022563440FE9C18740ECE6765AC05FAF024A64B026E7E408840819E962E7E5F401AE3'
    },
    'S-D': {
        modulusLength: 1024,
        p: '0x80F102D32B0FD167D069C27A307ADAD2C466091904DBAA55D5B8CC7026F2F7A1919B890CB652C40E054E1E9306735B43D7B279EDDF9102001CD9E1A831FE8A163EED89AB07CF2ABE8242AC9DEDDDBF98D62CDDD1EA4F5F15D3A42A6677BDD293B24260C0F27C0F1D15948614D567B66FA902BAA11A69AE3BCEADBB83E399C9B5',
        q: '0xF0F544C418AAC234F683F033511B65C21651A6078BDA2D69BB9F732867502149',
        a: '0x6BCC0B4FADB3889C1E06ADD23CC09B8AB6ECDEDF73F04632595EE4250005D6AF5F5ADE44CB1E26E6263C672347CFA26F9E9393681E6B759733784CDE5DBD9A14A39369DFD99FA85CC0D10241C4010343F34A91393A706CF12677CBFA1F578D6B6CFBE8A1242CFCC94B3B653A476E145E3862C18CC3FED8257CFEF74CDB205BF1'
    },
    'X-A': {
        modulusLength: 1024,
        p: '0xCA3B3F2EEE9FD46317D49595A9E7518E6C63D8F4EB4D22D10D28AF0B8839F079F8289E603B03530784B9BB5A1E76859E4850C670C7B71C0DF84CA3E0D6C177FE9F78A9D8433230A883CD82A2B2B5C7A3306980278570CDB79BF01074A69C9623348824B0C53791D53C6A78CAB69E1CFB28368611A397F50F541E16DB348DBE5F',
        q: '0xCAE4D85F80C147704B0CA48E85FB00A9057AA4ACC44668E17F1996D7152690D9',
        a: '0xBE27D652F2F1E339DA734211B85B06AE4DE236AA8FBEEB3F1ADCC52CD43853777E834A6A518138678A8ADBD3A55C70A7EAB1BA7A0719548677AAF4E609FFB47F6B9D7E45B0D06D83D7ADC53310ABD85783E7317F7EC73268B6A9C08D260B85D8485696CA39C17B17F044D1E050489036ABD381C5E6BF82BA352A1AFF136601AF'
    },
    'X-B': {
        modulusLength: 1024,
        p: '0x9286DBDA91ECCFC3060AA5598318E2A639F5BA90A4CA656157B2673FB191CD0589EE05F4CEF1BD13508408271458C30851CE7A4EF534742BFB11F4743C8F787B11193BA304C0E6BCA25701BF88AF1CB9B8FD4711D89F88E32B37D95316541BF1E5DBB4989B3DF13659B88C0F97A3C1087B9F2D5317D557DCD4AFC6D0A754E279',
        q: '0xC966E9B3B8B7CDD82FF0F83AF87036C38F42238EC50A876CD390E43D67B6013F',
        a: '0x7E9C3096676F51E3B2F9884CF0AC2156779496F410E049CED7E53D8B7B5B366B1A6008E5196605A55E89C3190DABF80B9F1163C979FCD18328DAE5E9048811B370107BB7715F82091BB9DE0E33EE2FED6255474F8769FCE5EAFAEEF1CB5A32E0D5C6C2F0FC0B3447072947F5B4C387666993A333FC06568E534AD56D2338D729'
    },
    'X-C': {
        modulusLength: 1024,
        p: '0xB194036ACE14139D36D64295AE6C50FC4B7D65D8B340711366CA93F383653908EE637BE428051D86612670AD7B402C09B820FA77D9DA29C8111A8496DA6C261A53ED252E4D8A69A20376E6ADDB3BDCD331749A491A184B8FDA6D84C31CF05F9119B5ED35246EA4562D85928BA1136A8D0E5A7E5C764BA8902029A1336C631A1D',
        q: '0x96120477DF0F3896628E6F4A88D83C93204C210FF262BCCB7DAE450355125259',
        a: '0x3F1817052BAA7598FE3E4F4FC5C5F616E122CFF9EBD89EF81DC7CE8BF56CC64B43586C80F1C4F56DD5718FDD76300BE336784259CA25AADE5A483F64C02A20CF4A10F9C189C433DEFE31D263E6C9764660A731ECCAECB74C8279303731E8CF69205BC73E5A70BDF93E5BB681DAB4EEB9C733CAAB2F673C475E0ECA921D29782E'
    }
};

/* 
 * BigInteger arithmetic tools 
 */
const DB = 28, DM = (1 << DB) - 1, DV = 1 << DB;
const FV = Math.pow(2, 52), F1 = 52 - DB, F2 = 2 * DB - 52;

function am(y: any, i: number, x: number, w: any, j: number, c: number, n: number) {
    let xl = x & 0x3fff, xh = x >> 14;
    while (--n >= 0) {
        let l = y[i] & 0x3fff;
        let h = y[i++] >> 14;
        let m = xh * l + h * xl;
        l = xl * l + ((m & 0x3fff) << 14) + w[j] + c;
        c = (l >> 28) + (m >> 14) + xh * h;
        w[j++] = l & 0xfffffff;
    }
    return c;
}

function nbi(words: number) {
    const r: any = new Array(Math.ceil(words));
    r.s = 0;
    r.t = 0;
    return r;
}

function copyTo(x: any, r: any) {
    for (let i = x.t - 1; i >= 0; --i)
        r[i] = x[i];
    r.t = x.t;
    r.s = x.s;
    return r;
}

function copy(x: any) {
    return copyTo(x, nbi(x.t));
}

function setInt(x: any, i: number) {
    x.t = 1;
    x.s = (i < 0) ? -1 : 0;
    if (i > 0)
        x[0] = i;
    else if (i < -1)
        x[0] = i + DV;
    else
        x.t = 0;
    return x;
}

function nbv(i: number) {
    const r = nbi(1);
    setInt(r, i);
    return r;
}

const ZERO = nbv(0), ONE = nbv(1), THREE = nbv(3);

function clamp(x: any) {
    const c = x.s & DM;
    while (x.t > 0 && x[x.t - 1] === c)
        --x.t;
    return x;
}

function subTo(x: any, a: any, r: any) {
    let i = 0, c = 0, m = Math.min(a.t, x.t);
    while (i < m) {
        c += x[i] - a[i];
        r[i++] = c & DM;
        c >>= DB;
    }
    if (a.t < x.t) {
        c -= a.s;
        while (i < x.t) {
            c += x[i];
            r[i++] = c & DM;
            c >>= DB;
        }
        c += x.s;
    }
    else {
        c += x.s;
        while (i < a.t) {
            c -= a[i];
            r[i++] = c & DM;
            c >>= DB;
        }
        c -= a.s;
    }
    r.s = (c < 0) ? -1 : 0;
    if (c < -1)
        r[i++] = DV + c;
    else if (c > 0)
        r[i++] = c;
    r.t = i;
    return clamp(r);
}

function sub_bn(x: any, y: any) {
    return subTo(x, y, nbi(x.t));
}

function addTo(x: any, a: any, r: any) {
    let i = 0, c = 0, m = Math.min(a.t, x.t);
    while (i < m) {
        c += x[i] + a[i];
        r[i++] = c & DM;
        c >>= DB;
    }
    if (a.t < x.t) {
        c += a.s;
        while (i < x.t) {
            c += x[i];
            r[i++] = c & DM;
            c >>= DB;
        }
        c += x.s;
    }
    else {
        c += x.s;
        while (i < a.t) {
            c += a[i];
            r[i++] = c & DM;
            c = c >> DB;
        }
        c += a.s;
    }
    r.s = (c < 0) ? -1 : 0;
    if (c > 0)
        r[i++] = c;
    else if (c < -1)
        r[i++] = DV + c;
    r.t = i;
    return clamp(r);
}

function add_bn(x: any, y: any) {
    return addTo(x, y, nbi(x.t));
}

function negTo(x: any, r: any) {
    return subTo(ZERO, x, r);
}

function neg_bn(x: any) {
    return negTo(x, nbi(x.t));
}

function absTo(x: any, r: any) {
    return (x.s < 0) ? negTo(x, r) : copyTo(x, r);
}

function abs_bn(x: any) {
    return (x.s < 0) ? neg_bn(x) : x;
}

function compare_bn(x: any, a: any) {
    let r = x.s - a.s;
    if (r !== 0)
        return r;
    let i = x.t;
    r = i - a.t;
    if (r !== 0)
        return (x.s < 0) ? -r : r;
    while (--i >= 0)
        if ((r = x[i] - a[i]) !== 0)
            return r;
    return 0;
}

function equals_bn(x: any, y: any) {
    return(compare_bn(x, y) === 0);
}

function nbits(x: number) {
    let r = 1, t;
    if ((t = x >>> 16) !== 0) { x = t; r += 16; }
    if ((t = x >> 8) !== 0) { x = t; r += 8; }
    if ((t = x >> 4) !== 0) { x = t; r += 4; }
    if ((t = x >> 2) !== 0) { x = t; r += 2; }
    if ((t = x >> 1) !== 0) { x = t; r += 1; }
    return r;
}

function dshlTo(x: any, n: number, r: any) {
    let i;
    for (i = x.t - 1; i >= 0; --i)
        r[i + n] = x[i];
    for (i = n - 1; i >= 0; --i)
        r[i] = 0;
    r.t = x.t + n;
    r.s = x.s;
    return r;
}
function dshrTo(x: any, n: number, r: any) {
    for (let i = n; i < x.t; ++i)
        r[i - n] = x[i];
    r.t = Math.max(x.t - n, 0);
    r.s = x.s;
    return r;
}

function shlTo(x: any, n: number, r: any) {
    let bs = n % DB;
    let cbs = DB - bs;
    let bm = (1 << cbs) - 1;
    let ds = Math.floor(n / DB), c = (x.s << bs) & DM, i;
    for (i = x.t - 1; i >= 0; --i) {
        r[i + ds + 1] = (x[i] >> cbs) | c;
        c = (x[i] & bm) << bs;
    }
    for (i = ds - 1; i >= 0; --i)
        r[i] = 0;
    r[ds] = c;
    r.t = x.t + ds + 1;
    r.s = x.s;
    return clamp(r);
}

function shrTo(x: any, n: number, r: any) {
    r.s = x.s;
    let ds = Math.floor(n / DB);
    if (ds >= x.t) {
        r.t = 0;
        return;
    }
    let bs = n % DB;
    let cbs = DB - bs;
    let bm = (1 << bs) - 1;
    r[0] = x[ds] >> bs;
    for (let i = ds + 1; i < x.t; ++i) {
        r[i - ds - 1] |= (x[i] & bm) << cbs;
        r[i - ds] = x[i] >> bs;
    }
    if (bs > 0)
        r[x.t - ds - 1] |= (x.s & bm) << cbs;
    r.t = x.t - ds;
    return clamp(r);
}

function shl_bn(x: any, n: number) {
    const r = nbi(x.t);
    if (n < 0) shrTo(x, -n, r);
    else shlTo(x, n, r);
    return r;
}

function shr_bn(x: any, n: number) {
    const r = nbi(x.t);
    if (n < 0) shlTo(x, -n, r);
    else shrTo(x, n, r);
    return r;
}

function bitLength_bn(x: any) {
    if (x.t <= 0)
        return 0;
    return DB * (x.t - 1) + nbits(x[x.t - 1] ^ (x.s & DM));
}

function mulTo(b: any, a: any, r: any) {
    const x = abs_bn(b), y = abs_bn(a);
    let i = x.t;
    r.t = i + y.t;
    while (--i >= 0)
        r[i] = 0;
    for (i = 0; i < y.t; ++i)
        r[i + x.t] = am(x, 0, y[i], r, i, 0, x.t);
    r.s = 0;
    if (b.s !== a.s)
        subTo(ZERO, r, r);
    return clamp(r);
}

function mul_bn(x: any, y: any) {
    return mulTo(x, y, nbi(x.t + y.t));
}

function sqrTo(a: any, r: any) {
    const x = abs_bn(a);
    let i = r.t = 2 * x.t;
    while (--i >= 0)
        r[i] = 0;
    for (i = 0; i < x.t - 1; ++i) {
        let c = am(x, i, x[i], r, 2 * i, 0, 1);
        if ((r[i + x.t] += am(x, i + 1, 2 * x[i], r, 2 * i + 1, c, x.t - i - 1)) >= DV) {
            r[i + x.t] -= DV;
            r[i + x.t + 1] = 1;
        }
    }
    if (r.t > 0)
        r[r.t - 1] += am(x, i, x[i], r, 2 * i, 0, 1);
    r.s = 0;
    return clamp(r);
}

function sqr_bn(a: any) {
    return sqrTo(a, nbi(a.t * 2));
}

function divRemTo(n: any, m: any, q: any, r: any) {
    const pm = abs_bn(m);
    if (pm.t <= 0)
        throw new OperationError('Division by zero');
    const pt = abs_bn(n);
    if (pt.t < pm.t) {
        if (q) setInt(q, 0);
        if (r) copyTo(n, r);
        return q;
    }
    if (!r) r = nbi(m.t);
    const y = nbi(m.t), ts = n.s, ms = m.s;
    const nsh = DB - nbits(pm[pm.t - 1]);
    if (nsh > 0) {
        shlTo(pm, nsh, y);
        shlTo(pt, nsh, r);
    }
    else {
        copyTo(pm, y);
        copyTo(pt, r);
    }
    const ys = y.t;
    const y0 = y[ys - 1];
    if (y0 === 0) return q;
    const yt = y0 * (1 << F1) + ((ys > 1) ? y[ys - 2] >> F2 : 0);
    const d1 = FV / yt, d2 = (1 << F1) / yt, e = 1 << F2;
    let i = r.t, j = i - ys, t = !q ? nbi(Math.max(n.t - m.t, 1)) : q;
    dshlTo(y, j, t);
    if (compare_bn(r, t) >= 0) {
        r[r.t++] = 1;
        subTo(r, t, r);
    }
    dshlTo(ONE, ys, t);
    subTo(t, y, y);
    while (y.t < ys) y[y.t++] = 0;
    while (--j >= 0) {
        let qd = (r[--i] === y0) ? DM : Math.floor(r[i] * d1 + (r[i - 1] + e) * d2);
        if ((r[i] += am(y, 0, qd, r, j, 0, ys)) < qd) {
            dshlTo(y, j, t);
            subTo(r, t, r);
            while (r[i] < --qd) subTo(r, t, r);
        }
    }
    if (q) {
        dshrTo(r, ys, q);
        if (ts !== ms) subTo(ZERO, q, q);
    }
    r.t = ys;
    clamp(r);
    if (nsh > 0) shrTo(r, nsh, r);
    if (ts < 0) subTo(ZERO, r, r);
    return q;
}

function modTo(b: any, a: any, r: any) {
    divRemTo(abs_bn(b), a, null, r);
    if (b.s < 0 && compare_bn(r, ZERO) > 0)
        subTo(a, r, r);
    return r;
}

function mod_bn(b: any, a: any) {
    return modTo(b, a, nbi(a.t));
}

function div_bn(b: any, a: any) {
    return divRemTo(b, a, nbi(Math.max(b.t - a.t, 1)), null);
}

function isEven(x: any) {
    return ((x.t > 0) ? (x[0] & 1) : x.s) === 0;
}

function isZero(x: any) {
    return equals_bn(x, ZERO);
}

function sig(x: any) {
    if (x.s < 0) return -1;
    else if (x.t <= 0 || (x.t === 1 && x[0] <= 0)) return 0;
    else return 1;
}

function invMod(x: any, m: any) {
    const ac = isEven(m);
    if ((isEven(x) && ac) || sig(m) === 0)
        return ZERO;
    const u = copy(m), v = copy(x);
    const a = nbv(1), b = nbv(0), c = nbv(0), d = nbv(1);
    while (sig(u) !== 0) {
        while (isEven(u)) {
            shrTo(u, 1, u);
            if (ac) {
                if (!isEven(a) || !isEven(b)) {
                    addTo(a, x, a);
                    subTo(b, m, b);
                }
                shrTo(a, 1, a);
            }
            else if (!isEven(b))
                subTo(b, m, b);
            shrTo(b, 1, b);
        }
        while (isEven(v)) {
            shrTo(v, 1, v);
            if (ac) {
                if (!isEven(c) || !isEven(d)) {
                    addTo(c, x, c);
                    subTo(d, m, d);
                }
                shrTo(c, 1, c);
            }
            else if (!isEven(d))
                subTo(d, m, d);
            shrTo(d, 1, d);
        }
        if (compare_bn(u, v) >= 0) {
            subTo(u, v, u);
            if (ac) subTo(a, c, a);
            subTo(b, d, b);
        }
        else {
            subTo(v, u, v);
            if (ac) subTo(c, a, c);
            subTo(d, b, d);
        }
    }
    if (compare_bn(v, ONE) !== 0) return ZERO;
    if (compare_bn(d, m) >= 0) return sub_bn(d, m);
    if (sig(d) < 0) addTo(d, m, d);
    else return d;
    if (sig(d) < 0) return add_bn(d, m);
    else return d;
}

function testBit(x: any, n: number) {
    const j = Math.floor(n / DB);
    if (j >= x.t) return (x.s !== 0);
    return ((x[j] & (1 << (n % DB))) !== 0);
}

class Classic {
    m: any;
    constructor(m: any) { this.m = m; }
    convert(x: any) {
        if (x.s < 0 || compare_bn(x, this.m) >= 0) return mod_bn(x, this.m);
        else return x;
    }
    revert(x: any) { return x; }
    reduce(x: any) { modTo(x, this.m, x); }
    sqrTo(x: any, r: any) { sqrTo(x, r); this.reduce(r); }
    mulTo(x: any, y: any, r: any) { mulTo(x, y, r); this.reduce(r); }
}

function invDig(a: any) {
    if (a.t < 1) return 0;
    const x = a[0];
    if ((x & 1) === 0) return 0;
    let y = x & 3;
    y = (y * (2 - (x & 0xf) * y)) & 0xf;
    y = (y * (2 - (x & 0xff) * y)) & 0xff;
    y = (y * (2 - (((x & 0xffff) * y) & 0xffff))) & 0xffff;
    y = (y * (2 - x * y % DV)) % DV;
    return (y > 0) ? DV - y : -y;
}

class Montgomery {
    m: any; mp: number; mpl: number; mph: number; um: number; mt2: number;
    constructor(m: any) {
        this.m = m;
        this.mp = invDig(m);
        this.mpl = this.mp & 0x7fff;
        this.mph = this.mp >> 15;
        this.um = (1 << (DB - 15)) - 1;
        this.mt2 = 2 * m.t;
    }
    convert(x: any) {
        const r = nbi(x.t);
        dshlTo(abs_bn(x), this.m.t, r);
        divRemTo(r, this.m, null, r);
        if (x.s < 0 && compare_bn(r, ZERO) > 0) subTo(this.m, r, r);
        return r;
    }
    revert(x: any) {
        const r = nbi(x.t);
        copyTo(x, r);
        this.reduce(r);
        return r;
    }
    reduce(x: any) {
        while (x.t <= this.mt2) x[x.t++] = 0;
        for (let i = 0; i < this.m.t; ++i) {
            let j = x[i] & 0x7fff;
            let u0 = (j * this.mpl + (((j * this.mph + (x[i] >> 15) * this.mpl) & this.um) << 15)) & DM;
            j = i + this.m.t;
            x[j] += am(this.m, 0, u0, x, i, 0, this.m.t);
            while (x[j] >= DV) { x[j] -= DV; x[++j]++; }
        }
        clamp(x);
        dshrTo(x, this.m.t, x);
        if (compare_bn(x, this.m) >= 0) subTo(x, this.m, x);
    }
    sqrTo(x: any, r: any) { sqrTo(x, r); this.reduce(r); }
    mulTo(x: any, y: any, r: any) { mulTo(x, y, r); this.reduce(r); }
}

function dAddOffset(x: any, n: number, w: number) {
    if (n === 0) return;
    while (x.t <= w) x[x.t++] = 0;
    x[w] += n;
    while (x[w] >= DV) {
        x[w] -= DV;
        if (++w >= x.t) x[x.t++] = 0;
        ++x[w];
    }
}

function mulLowerTo(x: any, a: any, n: number, r: any) {
    let i = Math.min(x.t + a.t, n);
    r.s = 0; r.t = i;
    while (i > 0) r[--i] = 0;
    let j;
    for (j = r.t - x.t; i < j; ++i) r[i + x.t] = am(x, 0, a[i], r, i, 0, x.t);
    for (j = Math.min(a.t, n); i < j; ++i) am(x, 0, a[i], r, i, 0, n - i);
    return clamp(r);
}

function mulUpperTo(x: any, a: any, n: number, r: any) {
    --n;
    let i = r.t = x.t + a.t - n;
    r.s = 0;
    while (--i >= 0) r[i] = 0;
    for (i = Math.max(n - x.t, 0); i < a.t; ++i) r[x.t + i - n] = am(x, n - i, a[i], r, 0, 0, x.t + i - n);
    clamp(r);
    return dshrTo(r, 1, r);
}

class Barrett {
    m: any; r2: any; q3: any; mu: any;
    constructor(m: any) {
        this.r2 = nbi(2 * m.t);
        this.q3 = nbi(2 * m.t);
        dshlTo(ONE, 2 * m.t, this.r2);
        this.mu = div_bn(this.r2, m);
        this.m = m;
    }
    convert(x: any) {
        if (x.s < 0 || x.t > 2 * this.m.t) return mod_bn(x, this.m);
        else if (compare_bn(x, this.m) < 0) return x;
        else {
            const r = nbi(x.t);
            copyTo(x, r);
            this.reduce(r);
            return r;
        }
    }
    revert(x: any) { return x; }
    reduce(x: any) {
        dshrTo(x, this.m.t - 1, this.r2);
        if (x.t > this.m.t + 1) { x.t = this.m.t + 1; clamp(x); }
        mulUpperTo(this.mu, this.r2, this.m.t + 1, this.q3);
        mulLowerTo(this.m, this.q3, this.m.t + 1, this.r2);
        while (compare_bn(x, this.r2) < 0) dAddOffset(x, 1, this.m.t + 1);
        subTo(x, this.r2, x);
        while (compare_bn(x, this.m) >= 0) subTo(x, this.m, x);
    }
    sqrTo(x: any, r: any) { sqrTo(x, r); this.reduce(r); }
    mulTo(x: any, y: any, r: any) { mulTo(x, y, r); this.reduce(r); }
}

function expMod(x: any, e: any, m: any) {
    let i = bitLength_bn(e), k, r = nbv(1), z;
    if (i <= 0) return r;
    else if (i < 18) k = 1;
    else if (i < 48) k = 3;
    else if (i < 144) k = 4;
    else if (i < 768) k = 5;
    else k = 6;
    if (i < 8) z = new Classic(m);
    else if (isEven(m)) z = new Barrett(m);
    else z = new Montgomery(m);

    const g: any[] = [];
    let n = 3, k1 = k - 1, km = (1 << k) - 1;
    g[1] = z.convert(x);
    if (k > 1) {
        const g2 = nbi(m.t * 2);
        z.sqrTo(g[1], g2);
        while (n <= km) {
            g[n] = nbi(m.t * 2);
            z.mulTo(g2, g[n - 2], g[n]);
            n += 2;
        }
    }

    let j = e.t - 1, w, is1 = true, r2 = nbi(m.t * 2), t;
    i = nbits(e[j]) - 1;
    while (j >= 0) {
        if (i >= k1) w = (e[j] >> (i - k1)) & km;
        else {
            w = (e[j] & ((1 << (i + 1)) - 1)) << (k1 - i);
            if (j > 0) w |= e[j - 1] >> (DB + i - k1);
        }
        n = k;
        while ((w & 1) === 0) { w >>= 1; --n; }
        if ((i -= n) < 0) { i += DB; --j; }
        if (is1) { copyTo(g[w], r); is1 = false; }
        else {
            while (n > 1) { z.sqrTo(r, r2); z.sqrTo(r2, r); n -= 2; }
            if (n > 0) z.sqrTo(r, r2);
            else { t = r; r = r2; r2 = t; }
            z.mulTo(r2, g[w], r);
        }
        while (j >= 0 && (e[j] & (1 << i)) === 0) {
            z.sqrTo(r, r2);
            t = r; r = r2; r2 = t;
            if (--i < 0) { i = DB - 1; --j; }
        }
    }
    return z.revert(r);
}

function newFE(curve: any, x: any) {
    curve.r.reduce(x);
    x.q = curve.q;
    x.r = curve.r;
    return x;
}

function copyFE(a: any, x: any) {
    x.q = a.q; x.r = a.r; return x;
}

function negFE(a: any) { return copyFE(a, sub_bn(a.q, a)); }
function addFE(a: any, b: any) {
    const r = add_bn(a, b);
    if (compare_bn(r, a.q) > 0) subTo(r, a.q, r);
    return copyFE(a, r);
}
function subFE(a: any, b: any) {
    const r = sub_bn(a, b);
    if (r.s < 0) addTo(a.q, r, r);
    return copyFE(a, r);
}
function mulFE(a: any, b: any) { return newFE(a, mul_bn(a, b)); }
function sqrFE(a: any) { return newFE(a, sqr_bn(a)); }
function shlFE(a: any, i: number) { return newFE(a, shl_bn(a, i)); }
function invFE(a: any) { return copyFE(a, invMod(a, a.q)); }

function newEC(curve: any, x?: any, y?: any, z?: any) {
    return { curve, x, y, z: z || newFE(curve, ONE) };
}

function getX(point: any) {
    if (!point.zinv) point.zinv = invFE(point.z);
    return mulFE(point.x, point.zinv);
}

function getY(point: any) {
    if (!point.zinv) point.zinv = invFE(point.z);
    return mulFE(point.y, point.zinv);
}

function isInfinity(a: any) {
    if ((!a.x) && (!a.y)) return true;
    return isZero(a.z) && !isZero(a.y);
}

function equalsEC(a: any, b: any) {
    if (a === b) return true;
    if (isInfinity(a)) return isInfinity(b);
    if (isInfinity(b)) return isInfinity(a);
    let u = subFE(mulFE(b.y, a.z), mulFE(a.y, b.z));
    if (!isZero(u)) return false;
    let v = subFE(mulFE(b.x, a.z), mulFE(a.x, b.z));
    return isZero(v);
}

function negEC(a: any) { return newEC(a.curve, a.x, negFE(a.y), a.z); }

function twiceEC(b: any): any {
    if (isInfinity(b)) return b;
    if (sig(b.y) === 0) return b.curve.infinity;
    const x1 = b.x, y1 = b.y, y1z1 = mulFE(y1, b.z), y1sqz1 = mulFE(y1z1, y1), a = b.curve.a;
    let w = mulFE(sqrFE(x1), THREE);
    if (!isZero(a)) w = addFE(w, mulFE(sqrFE(b.z), a));
    const x3 = mulFE(shlFE(subFE(sqrFE(w), mulFE(shlFE(x1, 3), y1sqz1)), 1), y1z1);
    const y3 = subFE(mulFE(shlFE(subFE(mulFE(mulFE(w, THREE), x1), shlFE(y1sqz1, 1)), 2), y1sqz1), mulFE(sqrFE(w), w));
    const z3 = shlFE(mulFE(sqrFE(y1z1), y1z1), 3);
    return newEC(b.curve, x3, y3, z3);
}

function addEC(a: any, b: any): any {
    if (isInfinity(a)) return b;
    if (isInfinity(b)) return a;
    const u = subFE(mulFE(b.y, a.z), mulFE(a.y, b.z));
    const v = subFE(mulFE(b.x, a.z), mulFE(a.x, b.z));
    if (isZero(v)) { if (isZero(u)) return twiceEC(a); return a.curve.infinity; }
    const x1 = a.x, y1 = a.y, v2 = sqrFE(v), v3 = mulFE(v2, v), x1v2 = mulFE(x1, v2), zu2 = mulFE(sqrFE(u), a.z);
    const x3 = mulFE(subFE(mulFE(subFE(zu2, shlFE(x1v2, 1)), b.z), v3), v);
    const y3 = addFE(mulFE(subFE(subFE(mulFE(mulFE(x1v2, THREE), u), mulFE(y1, v3)), mulFE(zu2, u)), b.z), mulFE(u, v3));
    const z3 = mulFE(mulFE(v3, a.z), b.z);
    return newEC(a.curve, x3, y3, z3);
}

function mulEC(a: any, k: any) {
    if (isInfinity(a)) return a;
    if (sig(k) === 0) return a.curve.infinity;
    const h = mul_bn(k, THREE), neg = negEC(a);
    let R = a;
    for (let i = bitLength_bn(h) - 2; i > 0; --i) {
        R = twiceEC(R);
        let hBit = testBit(h, i), eBit = testBit(k, i);
        if (hBit !== eBit) R = addEC(R, hBit ? a : neg);
    }
    return R;
}

function mulTwoEC(a: any, j: any, x: any, k: any) {
    let i = Math.max(bitLength_bn(j), bitLength_bn(k)) - 1;
    let R = a.curve.infinity, both = addEC(a, x);
    while (i >= 0) {
        R = twiceEC(R);
        if (testBit(j, i)) { if (testBit(k, i)) R = addEC(R, both); else R = addEC(R, a); }
        else { if (testBit(k, i)) R = addEC(R, x); }
        --i;
    }
    return R;
}

function newCurve(q: any, a: any, b: any) {
    const curve: any = { q, r: new Barrett(q) };
    curve.a = newFE(curve, a); curve.b = newFE(curve, b);
    curve.infinity = newEC(curve);
    return curve;
}

function atobi(d: any) {
    const a = new Uint8Array(d), r = nbi(a.length * 8 / DB);
    r.t = 0; r.s = 0;
    let sh = 0;
    for (let i = 0, n = a.length; i < n; i++) {
        let x = a[i];
        if (sh === 0) r[r.t++] = x;
        else if (sh + 8 > DB) { r[r.t - 1] |= (x & ((1 << (DB - sh)) - 1)) << sh; r[r.t++] = (x >> (DB - sh)); }
        else r[r.t - 1] |= x << sh;
        sh += 8; if (sh >= DB) sh -= DB;
    }
    return clamp(r);
}

function bitoa(s: any, bitLength?: number) {
    let km = (1 << 8) - 1, m = false, r: number[] = [], i = s.t;
    let p = DB - (i * DB) % 8;
    if (i-- > 0) {
        let d;
        if (p < DB && (d = s[i] >> p) > 0) { m = true; r.push(d); }
        while (i >= 0) {
            if (p < 8) { d = (s[i] & ((1 << p) - 1)) << (8 - p); d |= s[--i] >> (p += DB - 8); }
            else { d = (s[i] >> (p -= 8)) & km; if (p <= 0) { p += DB; --i; } }
            if (d > 0) m = true;
            if (m) r.push(d);
        }
    }
    const r8 = new Uint8Array(bitLength ? bitLength / 8 : r.length);
    if (m) r8.set(r.reverse());
    return r8.buffer;
}

function htobi(s: any) {
    if (typeof s === 'number') return nbv(s);
    s = s.replace(/[^\-A-Fa-f0-9]/g, ''); if (!s) s = '0';
    const r = nbi(s.length / 7);
    let i = s.length, mi = false, sh = 0;
    while (--i >= 0) {
        let c = s.charAt(i); if (c === '-') { mi = true; continue; }
        let x = parseInt(c, 16); mi = false;
        if (sh === 0) r[r.t++] = x;
        else if (sh + 4 > DB) { r[r.t - 1] |= (x & ((1 << (DB - sh)) - 1)) << sh; r[r.t++] = (x >> (DB - sh)); }
        else r[r.t - 1] |= x << sh;
        sh += 4; if (sh >= DB) sh -= DB;
    }
    if (mi) subTo(ZERO, r, r);
    return clamp(r);
}

function bitoh(x: any) {
    if (x.s < 0) return "-" + bitoh(negTo(x, nbi(x.t)));
    let m = false, r = "", i = x.t;
    let p = DB - (i * DB) % 4;
    if (i-- > 0) {
        let d;
        if (p < DB && (d = x[i] >> p) > 0) { m = true; r = d.toString(16); }
        while (i >= 0) {
            if (p < 4) { d = (x[i] & ((1 << p) - 1)) << (4 - p); d |= x[--i] >> (p += DB - 4); }
            else { d = (x[i] >> (p -= 4)) & 0xf; if (p <= 0) { p += DB; --i; } }
            if (d > 0) m = true;
            if (m) r += d.toString(16);
        }
    }
    return "0x" + (m ? r : "0");
}

function swap_buf(s: ArrayBuffer): ArrayBuffer {
    const src = new Uint8Array(s), dst = new Uint8Array(src.length);
    for (let i = 0, n = src.length; i < n; i++) dst[n - i - 1] = src[i];
    return dst.buffer;
}

function get_buffer(d: any): ArrayBuffer {
    if (d instanceof CryptoOperationData) return d;
    else if (d && d.buffer && d.buffer instanceof CryptoOperationData)
        return d.byteOffset === 0 && d.byteLength === d.buffer.byteLength ?
                d.buffer : new Uint8Array(new Uint8Array(d, d.byteOffset, d.byteLength)).buffer;
    else throw new DataError('CryptoOperationData required');
}

export class GostSign {
    name: string;
    hash: GostDigest;
    procreator: string;
    bitLength: number;
    q: any;
    ukm: any;
    curve: any;
    P: any;
    peer_y: any;
    peer_Q: any;
    p: any;
    a: any;
    namedParam: string;
    namedCurve: string;
    modulusLength: number;

    constructor(algorithm: any) {
        algorithm = algorithm || {};
        this.name = (algorithm.name || 'GOST R 34.10') + '-' +
                ((algorithm.version || 2012) % 100) + '-' + (algorithm.length || 256) +
                (((algorithm.mode || 'SIGN') !== 'SIGN') ? '-' + algorithm.mode : '') +
                (typeof algorithm.namedParam === 'string' ? '/' + algorithm.namedParam : '') +
                (typeof algorithm.namedCurve === 'string' ? '/' + algorithm.namedCurve : '') +
                (typeof algorithm.sBox === 'string' ? '/' + algorithm.sBox : '');

        const version = algorithm.version || 2012;
        this.procreator = algorithm.procreator;
        this.ukm = algorithm.ukm;

        // Bind methods
        this.sign = this.sign.bind(this);
        this.verify = this.verify.bind(this);
        this.generateKey = this.generateKey.bind(this);
        this.generateMaskKey = this.generateMaskKey.bind(this);
        this.unwrapKey = this.unwrapKey.bind(this);
        this.wrapKey = this.wrapKey.bind(this);
        this.deriveBits = this.deriveBits.bind(this);
        this.deriveKey = this.deriveKey.bind(this);

        // Define parameters
        if (version === 1994) {
            let param = algorithm.param;
            if (!param) param = GostParams[(this as any).namedParam = (algorithm.namedParam || 'S-A').toUpperCase()];
            this.modulusLength = algorithm.modulusLength || param.modulusLength || 1024;
            this.p = htobi(param.p);
            this.q = htobi(param.q);
            this.a = htobi(param.a);
            if (algorithm['public']) this.peer_y = atobi(algorithm['public']);
        } else {
            let param = algorithm.curve;
            if (!param) param = ECGostParams[(this as any).namedCurve = (algorithm.namedCurve || 'S-256-A').toUpperCase()];
            const curve = this.curve = newCurve(htobi(param.p), htobi(param.a), htobi(param.b));
            this.P = newEC(curve, newFE(curve, htobi(param.x)), newFE(curve, htobi(param.y)));
            this.q = htobi(param.q);
            if (algorithm['public']) {
                const k2 = this.to2(algorithm['public']);
                this.peer_Q = newEC(this.curve, newFE(this.curve, k2[0]), newFE(this.curve, k2[1]));
            }
        }

        // Check bit length
        let hashLen, keyLen;
        if (this.curve) {
            keyLen = algorithm.length || bitLength_bn(this.q);
            if (keyLen > 508 && keyLen <= 512)
                keyLen = 512;
            else if (keyLen > 254 && keyLen <= 256)
                keyLen = 256;
            else
                throw new NotSupportedError('Support keys only 256 or 512 bits length');
            hashLen = keyLen;
        } else {
            keyLen = algorithm.modulusLength || bitLength_bn(this.p);
            if (keyLen > 1016 && keyLen <= 1024)
                keyLen = 1024;
            else if (keyLen > 508 && keyLen <= 512)
                keyLen = 512;
            else
                throw new NotSupportedError('Support keys only 512 or 1024 bits length');
            hashLen = 256;
        }
        this.bitLength = hashLen;
        (this as any).keyLength = keyLen;

        this.hash = new GostDigest({
            name: 'GOST R 34.11',
            version: this.curve ? (this.bitLength === 512 ? 2012 : (version === 2001 ? 1994 : 2012)) : 1994,
            length: this.bitLength,
            procreator: this.procreator,
            sBox: algorithm.sBox
        });
    }

    sign(privateKey: any, data: any): any {
        const b = get_buffer(data), alpha = atobi(this.hash_data(b)), q = this.q, x = mod_bn(atobi(get_buffer(privateKey)), q);
        let e = mod_bn(alpha, q); if (isZero(e)) e = ONE;
        let s = ZERO, k, r;
        while (isZero(s)) {
            r = ZERO;
            while (isZero(r)) {
                k = mod_bn(atobi(this.ukm || getSeed(this.bitLength)), q);
                if (this.curve) r = mod_bn(getX(mulEC(this.P, k)), q);
                else r = mod_bn(expMod(this.a, k, this.p), q);
            }
            s = mod_bn(add_bn(mul_bn(r, x), mul_bn(k, e)), q);
        }
        if (this.procreator === 'SC') return { r: bitoh(r), s: bitoh(s) };
        let zetta = this.from2(r, s, this.bitLength);
        if (this.procreator === 'CP' || this.procreator === 'VN') zetta = swap_buf(zetta);
        return zetta;
    }

    verify(publicKey: any, signature: any, data: any): boolean {
        const q = this.q; let r, s;
        if (this.procreator === 'SC') { r = htobi(signature.r); s = htobi(signature.s); }
        else {
            if (this.procreator === 'CP' || this.procreator === 'VN') signature = swap_buf(signature);
            const zetta = this.to2(signature); s = zetta[1]; r = zetta[0];
        }
        if (compare_bn(r, q) >= 0 || compare_bn(s, q) >= 0) return false;
        const alpha = atobi(this.hash_data(get_buffer(data)));
        let e = mod_bn(alpha, q); if (isZero(e)) e = ONE;
        const v = invMod(e, q), z1 = mod_bn(mul_bn(s, v), q), z2 = sub_bn(q, mod_bn(mul_bn(r, v), q));
        let R;
        if (this.curve) {
            const k2 = this.to2(publicKey), curve = this.curve, P = this.P;
            const Q = newEC(curve, newFE(curve, k2[0]), newFE(curve, k2[1]));
            R = mod_bn(getX(mulTwoEC(P, z1, Q, z2)), q);
        } else {
            const y = atobi(publicKey);
            R = mod_bn(mod_bn(mul_bn(expMod(this.a, z1, this.p), expMod(y, z2, this.p)), this.p), q);
        }
        return (compare_bn(R, r) === 0);
    }

    generateKey(): any {
        if (!this.curve) throw new NotSupportedError('Key generation for GOST R 34.10-94 not supported');
        let Q = this.curve.infinity;
        let d = ZERO;
        while (isInfinity(Q)) {
            d = ZERO;
            if (this.ukm) d = atobi(this.ukm);
            else while (isZero(d)) d = mod_bn(atobi(getSeed(this.bitLength)), this.q);
            Q = mulEC(this.P, d);
        }
        return { privateKey: bitoa(d, this.bitLength), publicKey: this.from2(getX(Q), getY(Q), this.bitLength) };
    }

    generateMaskKey(): ArrayBuffer {
        if (!this.curve) throw new NotSupportedError('Key generation for GOST R 34.10-94 not supported');
        let d = ZERO;
        while (isZero(d)) d = mod_bn(atobi(getSeed(this.bitLength)), this.q);
        return bitoa(d, this.bitLength);
    }

    unwrapKey(baseKey: any, data: any): ArrayBuffer {
        if (!this.curve) throw new NotSupportedError('Key wrapping GOST R 34.10-94 not supported');
        const q = this.q, x = mod_bn(atobi(get_buffer(data)), q), y = mod_bn(atobi(get_buffer(baseKey)), q);
        const z = this.procreator === 'VN' ? mod_bn(mul_bn(x, y), q) : mod_bn(mul_bn(x, invMod(y, q)), q);
        return bitoa(z);
    }

    wrapKey(baseKey: any, data: any): ArrayBuffer {
        if (!this.curve) throw new NotSupportedError('Key wrapping GOST R 34.10-94 not supported');
        const q = this.q, x = mod_bn(atobi(get_buffer(data)), q), y = mod_bn(atobi(get_buffer(baseKey)), q);
        const z = this.procreator === 'VN' ? mod_bn(mul_bn(x, invMod(y, q)), q) : mod_bn(mul_bn(x, y), q);
        return bitoa(z);
    }

    deriveBits(baseKey: any, length: number): ArrayBuffer {
        if (length < 8 || length > this.bitLength || length % 8 !== 0)
            throw new DataError('Length must be no more than ' + this.bitLength + ' bits and multiple of 8');
        const b = this.derive(baseKey), r = new Uint8Array(length / 8);
        r.set(new Uint8Array(b, 0, length / 8));
        return r.buffer;
    }

    deriveKey(baseKey: any): ArrayBuffer {
        const b = this.derive(baseKey), r = new Uint8Array(32);
        r.set(new Uint8Array(b, 0, 32));
        return r.buffer;
    }

    private derive(baseKey: any): ArrayBuffer {
        const ukm = atobi(this.ukm), q = this.q, x = mod_bn(atobi(get_buffer(baseKey)), q);
        let k;
        if (this.curve) {
            const K = mulEC(this.peer_Q, mod_bn(mul_bn(ukm, x), q));
            k = this.from2(getX(K), getY(K), this.bitLength);
        } else {
            k = bitoa(expMod(this.peer_y, x, this.p));
        }
        return this.hash_data(k);
    }

    private hash_data(d: any): ArrayBuffer {
        let res = this.hash.digest(d);
        if (this.procreator === 'SC' || (this.procreator === 'VN' && (this.hash as any).version === 2012))
            res = swap_buf(res);
        return res;
    }

    private to2(d: any): any[] {
        const b = get_buffer(d);
        if (b.byteLength % 2 > 0) throw new DataError('Buffer length must be even');
        const n = b.byteLength / 2;
        return [atobi(new Uint8Array(b, 0, n)), atobi(new Uint8Array(b, n, n))];
    }

    private from2(x: any, y: any, bitLength: number): ArrayBuffer {
        const a = bitoa(x, bitLength), b = bitoa(y, bitLength), d = new Uint8Array(a.byteLength + b.byteLength);
        d.set(new Uint8Array(a)); d.set(new Uint8Array(b), a.byteLength);
        return d.buffer;
    }
}
