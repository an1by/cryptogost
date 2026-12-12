/**
 * @file PKCS ASN.1 message syntax and converters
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
import { GostSecurity } from './gostSecurity';

const coding = new GostCoding();
const security = new GostSecurity();

const algorithms = security.algorithms;
const names = security.names;
const identifiers = security.identifiers;
const attributes_security = security.attributes;
const parameters = security.parameters;

const BER = coding.BER;
const PEM = coding.PEM;
const Chars = coding.Chars;
const Hex = coding.Hex;
const Int16 = coding.Int16;

function swapBytes(src: any): ArrayBuffer {
    if (src instanceof ArrayBuffer)
        src = new Uint8Array(src);
    const dst = new Uint8Array(src.length);
    for (let i = 0, n = src.length; i < n; i++)
        dst[n - i - 1] = src[i];
    return dst.buffer;
}

function isBinary(value: any): boolean {
    return value instanceof ArrayBuffer || (value && value.buffer instanceof ArrayBuffer);
}

function lpad(n: string, width: number): string {
    return n.length >= width ? n : new Array(width - n.length + 1).join('0') + n;
}

function npw2(n: number): number | undefined {
    return n <= 2 ? 2 : n <= 4 ? 4 : n <= 8 ? 8 : n <= 16 ? 16 :
            n <= 32 ? 32 : n <= 64 ? 64 : n <= 128 ? 128 : n <= 256 ? 256 :
            n < 512 ? 512 : n < 1024 ? 1024 : undefined;
}

const SInt = {
    encode: function (value: any, endian?: boolean | string) {
        return '0x' + Hex.encode(value, endian);
    },
    decode: function (value: any, endian?: boolean | string, len?: number) {
        if (typeof value === 'number')
            value = value.toString(16);
        const s = value.replace('0x', '');
        len = len || npw2(s.length);
        return Hex.decode(lpad(s, len!), endian);
    }
};

function assert(value: boolean) {
    if (value)
        throw Error('Invalid format');
}

function defineProperty(object: any, name: string, descriptor: any, enumerable?: boolean) {
    if (typeof descriptor !== 'object' || descriptor === null)
        descriptor = {value: descriptor};
    if (enumerable !== undefined)
        descriptor.enumerable = enumerable;
    if (descriptor.configurable === undefined)
        descriptor.configurable = true;
    if (descriptor.writable === undefined && descriptor.get === undefined && descriptor.set === undefined)
        descriptor.writable = true;
    Object.defineProperty(object, name, descriptor);
}

function defineProperties(object: any, properties: any, enumerable?: boolean) {
    for (const name in properties)
        defineProperty(object, name, properties[name], enumerable);
}

function getOwnPropertyDescriptor(object: any, name: string) {
    return Object.getOwnPropertyDescriptor(object, name);
}

function encode(format: string | boolean, object: any, tagNumber: number, tagClass?: number, tagConstructed?: boolean, uniformTitle?: string) {
    assert(object === undefined);
    const source: any = {
        tagNumber: tagNumber,
        tagClass: tagClass || 0x00,
        tagConstructed: tagConstructed || false,
        object: object
    };
    if (format === 'DER' || format === 'CER' || format === true)
        return BER.encode(source, format === true ? 'DER' : format as string);
    if (format === 'PEM')
        return PEM.encode(source, uniformTitle);
    return source;
}

function decode(source: any, tagNumber: number, tagClass?: number, tagConstructed?: boolean, uniformTitle?: string) {
    assert(source === undefined);

    if (typeof source === 'string')
        source = PEM.decode(source, uniformTitle, false);
    if (isBinary(source)) {
        try {
            source = PEM.decode(Chars.encode(source), uniformTitle, true);
        } catch (e) {
            source = BER.decode(source);
        }
    }

    tagClass = tagClass || 0;
    tagConstructed = tagConstructed || false;
    if (source.tagNumber === undefined) {
        source = encode(true, source.object, tagNumber, tagClass,
                source.object instanceof Array);
        source = BER.decode(source);
    }

    assert(source.tagClass !== tagClass ||
            source.tagNumber !== tagNumber ||
            source.tagConstructed !== tagConstructed);
    if (tagClass === 0 && tagNumber === 0x05)
        return null;
    else
        return source.object;
}

function extend(Super: any, Class: any, propertiesObject?: any, propertiesClass?: any): any {
    if (typeof Class !== 'function') {
        propertiesClass = propertiesObject;
        propertiesObject = Class;
        Class = function (this: any) {
            Super.apply(this, arguments);
        };
    }
    Class.prototype = Object.create(Super.prototype, {
        constructor: {
            value: Class
        },
        superclass: {
            value: Super.prototype
        }
    });
    if (propertiesObject)
        defineProperties(Class.prototype, propertiesObject);
    if (Super !== Object) {
        for (const name of Object.getOwnPropertyNames(Super)) {
            if (name !== 'prototype' && name !== 'length' && name !== 'name') {
                try {
                    Class[name] = Super[name];
                } catch (e) {}
            }
        }
    }
    Class.super = Super;
    if (propertiesClass)
        defineProperties(Class, propertiesClass, true);
    return Class;
}

function ASN1Object(this: any, object: any) {
    this.object = object;
}

ASN1Object.prototype.object = undefined;

ASN1Object.prototype._set = function (Class: any, propName: string, value: any) {
    Class.property(propName).set.call(this, value);
};

ASN1Object.prototype._get = function (Class: any, propName: string) {
    return Class.property(propName).get.call(this);
};

ASN1Object.prototype._call = function (Class: any, methodName: string, args: any[]) {
    return Class.method(methodName).apply(this, args);
};

ASN1Object.prototype.hasProperty = function (propName: string) {
    return (this as any).hasOwnProperty(propName) ||
            !!(this.constructor as any).property(propName);
};

ASN1Object.prototype.encode = function (_format?: string | boolean): any {
    return this.object;
};

(ASN1Object as any).decode = function (source: any): any {
    return new (this as any)(source);
};

(ASN1Object as any).property = function (propName: string): any {
    let proto = (this as any).prototype;
    while (proto) {
        const descriptor = getOwnPropertyDescriptor(proto, propName);
        if (descriptor)
            return descriptor;
        else
            proto = proto.superclass;
    }
};

(ASN1Object as any).method = function (methodName: string): any {
    let proto = (this as any).prototype;
    while (proto) {
        if (proto[methodName])
            return proto[methodName];
        else
            proto = proto.superclass;
    }
};

const PRIMITIVE = (tagNumber: number) => {
    return extend(ASN1Object, {
        encode: function (this: any, format: any) {
            return encode(format, this.object, tagNumber);
        }
    }, {
        decode: function (this: any, source: any) {
            return new this(decode(source, tagNumber));
        }
    });
};

const ANY = ASN1Object;
const BOOLEAN = PRIMITIVE(0x01);
const IA5String = PRIMITIVE(0x16);
const NumericString = PRIMITIVE(0x12);
const PrintableString = PRIMITIVE(0x13);
const TeletexString = PRIMITIVE(0x14);
const UTF8String = PRIMITIVE(0x0c);
const UTCTime = PRIMITIVE(0x17);
const GeneralizedTime = PRIMITIVE(0x18);
const UniversalString = PRIMITIVE(0x1C);
const BMPString = PRIMITIVE(0x1e);

const NULL = extend(PRIMITIVE(0x05), {
    object: {
        get: function () {
            return null;
        },
        set: function (object: any) {
            assert(object !== null);
        }
    }
});

const PRIMITIVE_CODE = (tagNumber: number) => {
    const Class = extend(PRIMITIVE(tagNumber), function (this: any, object: any) {
        if (this instanceof Class)
            Class.super.apply(this, arguments);
        else
            return CODE(object);
    });

    function CODE(structure: any) {
        return extend(PRIMITIVE(tagNumber), function (this: any, object: any) {
            Class.super.call(this, object);
        }, {
            encode: function (this: any, format: any) {
                return encode(format, structure[this.object], tagNumber);
            }
        }, {
            decode: function (this: any, source: any) {
                const id = decode(source, tagNumber);
                for (const name in structure)
                    if (id === structure[name])
                        return new this(name);
                assert(true);
            }
        });
    }
    return Class;
};

const INTEGER = PRIMITIVE_CODE(0x02);
const ENUMERATED = PRIMITIVE_CODE(0x0a);

const OCTET_STRING = (() => {
    const Class = extend(PRIMITIVE(0x04), function (this: any, object: any) {
        if (this instanceof Class)
            Class.super.apply(this, arguments);
        else
            return WRAPPING(object);
    });
    function WRAPPING(WrappedClass: any) {
        if (WrappedClass) {
            return extend(WrappedClass, {
                encode: function (this: any, format: any) {
                    return encode(format, WrappedClass.method('encode').call(this, true), 0x04);
                }
            }, {
                decode: function (this: any, source: any) {
                    return WrappedClass.decode.call(this, decode(source, 0x04));
                }
            });
        } else
            return Class;
    }
    return Class;
})();

const BIT_STRING = (() => {
    const Class = extend(PRIMITIVE(0x03), function (this: any, object: any) {
        if (this instanceof Class)
            Class.super.apply(this, arguments);
        else if (typeof object === 'object' && object !== null && !(object instanceof ArrayBuffer) && !object.buffer)
            return MASK(object);
        else
            return WRAPPING(object);
    });

    function WRAPPING(WrappedClass: any) {
        if (WrappedClass) {
            return extend(WrappedClass, {
                encode: function (this: any, format: any) {
                    return encode(format, WrappedClass.method('encode').call(this, true), 0x03);
                }
            }, {
                decode: function (this: any, source: any) {
                    return WrappedClass.decode.call(this, decode(source, 0x03));
                }
            });
        } else
            return Class;
    }

    function MASK(structure: any) {
        return extend(ASN1Object, function (this: any, object: any, numbits: number) {
            ASN1Object.call(this, object);
            this.numbits = numbits || 0;
        }, {
            encode: function (this: any, format: any) {
                const object = this.object;
                let data: any[] = [];
                if (object instanceof Array) {
                    for (let i = 0, n = object.length; i < n; i++) {
                        const j = structure[object[i]];
                        if (j !== undefined)
                            data[j] = '1';
                    }
                    for (let i = 0, n = Math.max(data.length, this.numbits); i < n; i++)
                        if (!data[i])
                            data[i] = '0';
                    data = (data as any).join('');
                } else
                    data = ['0'] as any;
                return encode(format, data, 0x03);
            }
        }, {
            decode: function (this: any, source: any) {
                const data = decode(source, 0x03);
                const object: any[] = [];
                for (const name in structure) {
                    const i = structure[name];
                    if (data.charAt(i) === '1')
                        object.push(name);
                }
                return new this(object, data.length);
            }
        });
    }

    return Class;
})();

const COMBINE = (Class: any) => {
    Class.combine = function (owner: any, valueName: string) {
        for (const name in Class.prototype) {
            if (Class.prototype.hasOwnProperty(name) && !owner.hasProperty(name)) {
                defineProperty(owner, name, (function (name) {
                    return {
                        get: function (this: any) {
                            return this[valueName] && this[valueName][name];
                        },
                        set: function (this: any, object: any) {
                            if (!this[valueName])
                                this[valueName] = {};
                            this[valueName][name] = object;
                        },
                        configurable: false,
                        enumerable: true
                    };
                })(name));
            }
        }
    };
    return Class;
};

const SEQUENCE = (structure: any, uniformTitle?: string) => {
    const Class = extend(ASN1Object, function (this: any, object: any, check: boolean) {
        defineProperty(this, 'items', {
            writable: true,
            value: {}
        });
        if (typeof object === 'string' || isBinary(object))
            this.decode(object);
        else if (object !== undefined) {
            this.object = object;
            if (check)
                this.check();
        }
    }, {
        object: {
            get: function (this: any) {
                return this;
            },
            set: function (this: any, object: any) {
                if (object instanceof Class) {
                    this.items = object.items;
                    for (const name in structure) {
                        const ItemClass = this.getItemClass(name, this.items);
                        if (ItemClass.combine)
                            ItemClass.combine(this, name);
                    }
                } else {
                    const data: any = {};
                    for (const name in structure) {
                        const item = object[name];
                        const ItemClass = this.getItemClass(name, data);
                        if (item !== undefined) {
                            data[name] = new ItemClass(item);
                        } else if (ItemClass.combine) {
                            data[name] = new ItemClass(object);
                        }
                        if (ItemClass.combine)
                            ItemClass.combine(this, name);
                    }
                    this.items = data;
                }
            }
        },
        getItemClass: function (_name: string, _items: any) {
            return structure[_name];
        },
        encode: function (this: any, format: any) {
            const source: any[] = [];
            const items = this.items;
            for (const name in structure) {
                if (items[name]) {
                    const encoded = items[name].encode(true);
                    if (encoded !== undefined)
                        source.push(encoded);
                }
            }
            return encode(format, source, 0x10, 0, true, uniformTitle);
        },
        decode: function (this: any, source: any) {
            this.object = this.constructor.decode(source);
        },
        check: function (this: any) {
            this.constructor.decode(this.encode(true));
        }
    }, {
        encode: function (object: any, format: any) {
            return new this(object).encode(format);
        },
        decode: function (source: any) {
            source = decode(source, 0x10, 0, true, uniformTitle);
            const result = new (this as any)();
            const data = result.items = {};
            let i = 0;
            for (const name in structure) {
                const ItemClass = result.getItemClass(name, data);
                const item = ItemClass.decode(source[i]);
                if (item !== undefined) {
                    data[name] = item;
                    if (ItemClass.combine)
                        ItemClass.combine(result, name);
                    i++;
                }
            }
            return result;
        }
    });

    for (const name in structure) {
        defineProperty(Class.prototype, name, (function (name) {
            return {
                get: function (this: any) {
                    return this.items[name] && this.items[name].object;
                },
                set: function (this: any, object: any) {
                    if (object !== undefined) {
                        const ItemClass = this.getItemClass(name, this.items);
                        this.items[name] = new ItemClass(object);
                    } else
                        delete this.items[name];
                },
                configurable: false,
                enumerable: !structure[name].combine
            };
        })(name));
        if (structure[name].combine)
            structure[name].combine(Class.prototype, name);
    }
    return Class;
};

const ATTRIBUTE = (structure: any, typeName?: string, valueName?: string, ownerDefaultType?: any, uniformName?: string) => {
    const BaseClass = SEQUENCE(structure, uniformName);
    const DEFINE = (typeSet?: any, defaultType?: any): any => {
        typeName = typeName || 'type';
        valueName = valueName || 'value';
        defaultType = defaultType || ownerDefaultType || ANY;

        const Class = extend(BaseClass, function (this: any, object: any) {
            if (this instanceof Class) {
                BaseClass.apply(this, arguments);
            } else
                return DEFINE.apply(this, arguments);
        }, {
            getItemClass: function (name: string, items: any) {
                let ItemClass = structure[name];
                if (valueName === name) {
                    let type: any;
                    const typeId = items && items[typeName!];
                    if (typeId) {
                        const id = typeId.object;
                        if (typeSet) {
                            if (typeof typeSet === 'function')
                                type = typeSet(id);
                            else
                                type = typeSet[id];
                        }
                    }
                    type = type || defaultType || ANY;
                    ItemClass = ItemClass === ANY ? type :
                            ItemClass(type);
                }
                return ItemClass;
            }
        });

        defineProperty(Class.prototype, typeName, {
            get: function (this: any) {
                return this.items[typeName!] && this.items[typeName!].object;
            },
            set: function () {
                assert(true);
            },
            configurable: false,
            enumerable: true
        });

        return Class;
    };
    return DEFINE();
};

const OBJECT_IDENTIFIER = extend(ASN1Object, {
    encode: function (this: any, format: any) {
        let object = this.object;
        object = /^(\d+\.)+\d+$/.test(object) ? object : identifiers[object];
        assert(!object);
        return encode(format, object, 0x06);
    }
}, {
    decode: function (this: any, source: any) {
        const object = decode(source, 0x06);
        return new this(names[object] || object);
    }
});

const IMPLICIT = (Class: any) => {
    Class = Class || ANY;
    return extend(Class, {
        encode: function (this: any, format: any) {
            const source = Class.method('encode').call(this, format);
            if (typeof source === 'string' || isBinary(source))
                return source;
            if (source.tagNumber !== 0x04 && source.tagClass === 0 &&
                    !(source.object instanceof Array))
                return {object: BER.encode(source, 'DER', true)};
            else
                return {object: source.object};
        }
    }, {
        decode: function (this: any, source: any) {
            if (typeof source === 'string' || isBinary(source)) {
                return Class.decode.call(this, source);
            } else {
                source = {
                    object: source.object,
                    header: source.header,
                    content: source.content
                };
                return Class.decode.call(this, source);
            }
        }
    });
};

const EXPLICIT = (Class: any) => {
    Class = Class || ANY;
    return extend(Class, {
        encode: function (this: any, format: any) {
            const source = Class.method('encode').call(this, format);
            if (typeof source === 'string' || isBinary(source))
                return source;
            return {object: [source]};
        }
    }, {
        decode: function (this: any, source: any) {
            if (typeof source === 'string' || isBinary(source)) {
                return Class.decode.call(this, source);
            } else
                return Class.decode.call(this, source.object[0]);
        }
    });
};

const CTX = (number: number, ContentClass: any) => {
    function CTX(this: any) {
        ContentClass.apply(this, arguments);
    }
    return extend(ContentClass, CTX, {
        encode: function (this: any, format: any) {
            const source = ContentClass.method('encode').call(this, format);
            if (typeof source === 'string' || isBinary(source))
                return source;
            source.tagNumber = number;
            source.tagClass = 0x02;
            source.tagConstructed = source.object instanceof Array;
            return source;
        }
    }, {
        decode: function (this: any, source: any) {
            assert(source.tagNumber !== undefined &&
                    (source.tagClass !== 0x02 || source.tagNumber !== number));
            return ContentClass.decode.call(this, source);
        }
    });
};

const ARRAY_OF = (tagNumber: number) => {
    return function (ItemClassDef: any, typeAndValue?: any) {
        ItemClassDef = ItemClassDef || ANY;
        const DEFINE = (typeSet?: any, defaultType?: any): any => {
            const ItemClass = typeof ItemClassDef === 'function' &&
                    typeSet !== undefined ?
                    ItemClassDef(typeSet, defaultType) : ItemClassDef;

            if (typeAndValue) {
                const Class = extend(ASN1Object, function (this: any, object: any) {
                    if (this instanceof Class) {
                        defineProperty(this, 'items', {
                            writable: true,
                            value: {}
                        });
                        ASN1Object.call(this, object || {});
                    } else
                        return DEFINE.apply(this, arguments);
                }, {
                    object: {
                        get: function (this: any) {
                            this.read();
                            return this;
                        },
                        set: function (this: any, object: any) {
                            if (object instanceof Class) {
                                object.read();
                                this.items = object.items;
                            } else {
                                const data: any = {};
                                for (const id in object) {
                                    const item = object[id];
                                    data[id] = this.createItem(item, id);
                                }
                                this.items = data;
                            }
                            this.reset();
                        }
                    },
                    createItem: function (value: any, type: any) {
                        const object: any = {};
                        object[typeAndValue.typeName] = type;
                        object[typeAndValue.valueName] = value;
                        return new ItemClass(object);
                    },
                    getItemValue: function (this: any, id: any) {
                        const item = this.items[id];
                        return item.object[typeAndValue.valueName];
                    },
                    setItemValue: function (this: any, id: any, value: any) {
                        const item = this.items[id];
                        item.object[typeAndValue.valueName] = value;
                    },
                    isItemType: function (id: any) {
                        return identifiers[id];
                    },
                    reset: function (this: any) {
                        const items = this.items;
                        for (const id in this)
                            if (this.hasOwnProperty(id) && !this.items[id] &&
                                    this.isItemType(id))
                                delete this[id];
                        for (const id in items)
                            this[id] = this.getItemValue(id);
                    },
                    read: function (this: any) {
                        const items = this.items;
                        for (const id in this) {
                            if (this.isItemType(id)) {
                                if (!this.items[id]) {
                                    items[id] = this.createItem(this[id], id);
                                    this[id] = this.getItemValue(id);
                                } else if (this.getItemValue(id) !== this[id]) {
                                    this.setItemValue(id, this[id]);
                                }
                            }
                        }
                    },
                    encode: function (this: any, format: any) {
                        this.read();
                        const object = this.items, source: any[] = [];
                        for (const id in object) {
                            const encoded = object[id].encode(true);
                            if (encoded !== undefined)
                                source.push(encoded);
                        }
                        return encode(format, source, tagNumber, 0, true);
                    },
                    decode: function (this: any, source: any) {
                        this.object = this.constructor.decode(source);
                    },
                    check: function (this: any) {
                        this.constructor.decode(this.encode(true));
                    }
                }, {
                    encode: function (object: any, format: any) {
                        return new this(object).encode(format);
                    },
                    decode: function (source: any) {
                        source = decode(source, tagNumber, 0, true);
                        const result = new (this as any)(), data = result.items = {};
                        for (let i = 0, n = source.length; i < n; i++) {
                            const item = ItemClass.decode(source[i]);
                            const id = item.object[typeAndValue.typeName];
                            data[id] = item;
                        }
                        result.reset();
                        return result;
                    }
                });
                return Class;
            } else {
                const ArrayClass = extend(ASN1Object, function (this: any, object: any) {
                    if (this instanceof ArrayClass) {
                        defineProperties(this, {
                            items: {
                                writable: true,
                                value: []
                            },
                            values: {
                                writable: true,
                                value: []
                            }
                        });
                        ASN1Object.call(this, object || []);
                    } else
                        return DEFINE.apply(this, arguments);
                }, {
                    object: {
                        get: function (this: any) {
                            this.read();
                            return this.values;
                        },
                        set: function (this: any, object: any) {
                            if (object instanceof ArrayClass) {
                                object.read();
                                this.items = object.items;
                            } else {
                                const data: any[] = [];
                                for (let i = 0, n = object.length; i < n; i++)
                                    data[i] = new ItemClass(object[i]);
                                this.items = data;
                            }
                            this.reset();
                        }
                    },
                    encode: function (this: any, format: any) {
                        this.read();
                        const data = this.items, source: any[] = [];
                        for (let i = 0, n = data.length; i < n; i++) {
                            const encoded = data[i].encode(true);
                            if (encoded !== undefined)
                                source.push(encoded);
                        }
                        return encode(format, source, tagNumber, 0, true);
                    },
                    decode: function (this: any, source: any) {
                        this.object = this.constructor.decode(source);
                    },
                    check: function (this: any) {
                        this.constructor.decode(this.encode(true));
                    },
                    reset: function (this: any) {
                        for (let i = 0, n = this.items.length; i < n; i++)
                            this.values[i] = this.items[i].object;
                    },
                    read: function (this: any) {
                        const items = this.items, values = this.values;
                        for (let i = 0, n = values.length; i < n; i++) {
                            if (!this.items[i]) {
                                items[i] = new ItemClass(values[i]);
                                values[i] = items[i].object;
                            } else if (items[i].object !== values[i])
                                items[i].object = values[i];
                        }
                    }
                }, {
                    encode: function (object: any, format: any) {
                        return new this(object).encode(format);
                    },
                    decode: function (source: any) {
                        source = decode(source, tagNumber, 0, true);
                        const result = new (this as any)();
                        result.items = [];
                        for (let i = 0, n = source.length; i < n; i++)
                            result.items.push(ItemClass.decode(source[i]));
                        result.reset();
                        return result;
                    }
                });
                return ArrayClass;
            }
        };
        return DEFINE();
    };
};

const SEQUENCE_OF = ARRAY_OF(0x10);
const SET_OF = ARRAY_OF(0x11);

const ENCLOSURE = (BaseClass: any, modifier?: any) => {
    if (modifier) {
        const Class = extend(ASN1Object, {
            object: {
                get: function (this: any) {
                    if (this.item)
                        return modifier.decode(this.item.object);
                    else
                        return undefined;
                },
                set: function (this: any, object: any) {
                    if (object !== undefined)
                        this.item = new BaseClass(modifier.encode(object));
                    else
                        delete this.item;
                }
            },
            encode: function (this: any, format: any) {
                return this.item.encode(format);
            }
        }, {
            decode: function (this: any, source: any) {
                const result = new this();
                result.item = BaseClass.decode(source);
                return result;
            }
        });
        for (const name in BaseClass)
            if (!Class[name])
                Class[name] = BaseClass[name];
        return Class;
    } else
        return BaseClass;
};

const SET_OF_SINGLE = (ItemClass: any) => {
    return ENCLOSURE(SET_OF(ItemClass), {
        encode: (item: any) => [item],
        decode: (item: any) => item[0]
    });
};

const CHOICE = (structure: any, define: any) => {
    return extend(ASN1Object, {
        object: {
            get: function (this: any) {
                return this.item && this.item.object;
            },
            set: function (this: any, object: any) {
                if (object instanceof ASN1Object) {
                    for (const name in structure)
                        if (object instanceof structure[name]) {
                            this.item = object;
                            return;
                        }
                }
                const name = typeof define === 'function' ? define(object) : define;
                assert(!name || !structure[name]);
                object = new structure[name](object);
                this.item = object;
            }
        },
        encode: function (this: any, format: any) {
            return this.item.encode(format);
        }
    }, {
        decode: function (this: any, source: any) {
            for (const name in structure) {
                try {
                    const item = structure[name].decode(source);
                    if (item !== undefined)
                        return new this(item);
                } catch (e) {}
            }
            assert(true);
        }
    });
};

const ENCAPSULATES = (WrappedClass: any) => {
    WrappedClass = WrappedClass || ANY;
    return extend(WrappedClass, {
        encode: function (this: any) {
            return BER.encode(WrappedClass.method('encode').call(this, true));
        }
    }, {
        encode: function (object: any, format: any) {
            return new (this as any)(object).encode(format);
        },
        decode: function (this: any, source: any) {
            return WrappedClass.decode.call(this, BER.decode(source));
        }
    });
};

const DEFAULT = (Class: any, optional: any) => {
    Class = Class || ANY;
    return extend(Class, {
        encode: function (this: any, format: any) {
            if (this.object === optional)
                return undefined;
            return Class.method('encode').call(this, format);
        }
    }, {
        decode: function (this: any, source: any) {
            if (source === undefined)
                return new this(optional);
            else {
                try {
                    return Class.decode.call(this, source);
                } catch (e) {
                    return undefined;
                }
            }
        }
    });
};

const OPTIONAL = (Class: any) => {
    Class = Class || ANY;
    return extend(Class, {}, {
        decode: function (this: any, source: any) {
            if (source === undefined)
                return undefined;
            else {
                try {
                    return Class.decode.call(this, source);
                } catch (e) {
                    return undefined;
                }
            }
        }
    });
};

const DEFAULT_NULL = (Class: any, optional: any) => {
    Class = Class || ANY;
    return extend(Class, {
        encode: function (this: any, format: any) {
            if (this.object === optional)
                return new (NULL as any)(null).encode(format);
            return Class.method('encode').call(this, format);
        }
    }, {
        decode: function (this: any, source: any) {
            if (source === undefined)
                return undefined;
            else if (source === null ||
                    (source.tagNumber === 0x05 && source.tagClass === 0))
                return new this(optional);
            else {
                try {
                    return Class.decode.call(this, source);
                } catch (e) {
                    return undefined;
                }
            }
        }
    });
};

const DirectoryString = CHOICE({
    teletexString: TeletexString,
    printableString: PrintableString,
    universalString: UniversalString,
    utf8String: UTF8String,
    bmpString: BMPString,
    numericString: NumericString
}, function (value: string) {
    return /^[A-Za-z0-9\.@\+\-\:\=\\\/\?\!\#\$\%\^\&\*\(\)\[\]\{\}\>\<\|\~]*$/.test(value) ? 'printableString' : 'utf8String';
});

const Time = CHOICE({
    utcTime: UTCTime,
    generalTime: GeneralizedTime
}, function (value: Date) {
    return value.getFullYear() >= 2050 ? 'generalTime' : 'utcTime';
});

const AttributeType = OBJECT_IDENTIFIER;
const AttributeValue = ANY;
const AttributeTypeAndValue = ATTRIBUTE({
    type: AttributeType,
    value: AttributeValue
});

const typeAndValue = {
    typeName: 'type',
    valueName: 'value'
};

const RelativeDistinguishedName = SET_OF_SINGLE(AttributeTypeAndValue({
    serialName: PrintableString,
    countryName: PrintableString,
    dnQualifier: PrintableString,
    emailAddress: IA5String,
    domainComponent: IA5String,
    SNILS: NumericString,
    OGRN: NumericString,
    INN: NumericString
}, DirectoryString));

const RDNSequence = SEQUENCE_OF(RelativeDistinguishedName, typeAndValue)();
const Name = CHOICE({rdnSequence: RDNSequence}, 'rdnSequence');
const Validity = COMBINE(SEQUENCE({notBefore: Time, notAfter: Time}));
const Version = INTEGER;
const Attribute = ATTRIBUTE({type: OBJECT_IDENTIFIER, value: ANY});
const Attributes = SET_OF(Attribute, typeAndValue);
const AttributeSequence = SEQUENCE_OF(Attribute, typeAndValue);

const FieldElement = INTEGER;
const Curve = SEQUENCE({
    a: FieldElement,
    b: FieldElement,
    seed: OPTIONAL(BIT_STRING)});

const ECPoint = OCTET_STRING(extend(ASN1Object, {
    encode: function (this: any) {
        const value = this.object;
        const len = Math.max(npw2(value.x.length - 2)!, npw2(value.y.length - 2)!) / 2,
                r = new Uint8Array(2 * len + 1);
        r[0] = 0x04;
        r.set(new Uint8Array(SInt.decode(value.x, false, len)), 1);
        r.set(new Uint8Array(SInt.decode(value.y, false, len)), len + 1);
        return r.buffer;
    }
}, {
    decode: function (this: any, value: ArrayBuffer) {
        const len = (value.byteLength - 1) / 2;
        return new this({
            x: SInt.encode(new Uint8Array(value, 1, len)),
            y: SInt.encode(new Uint8Array(value, len + 1, len))
        });
    }
}));

const FieldID = SEQUENCE({fieldType: OBJECT_IDENTIFIER, parameters: INTEGER});
const ECParameters = SEQUENCE({
    version: Version,
    fieldID: FieldID,
    curve: Curve,
    base: ECPoint,
    order: INTEGER,
    cofactor: OPTIONAL(INTEGER)});

const GostR3410Parameters = SEQUENCE({
    publicKeyParamSet: OBJECT_IDENTIFIER,
    digestParamSet: OBJECT_IDENTIFIER,
    encryptionParamSet: OPTIONAL(OBJECT_IDENTIFIER)});

const GostR3411Parameters = DEFAULT_NULL(OBJECT_IDENTIFIER, 'id-GostR3411-94-CryptoProParamSet');

const ECDHParameters = CHOICE({
    namedParameters: OBJECT_IDENTIFIER,
    ecParameters: ECParameters,
    implicitly: OPTIONAL(NULL)}, function (value: any) {
    return typeof value === 'string' || value instanceof String ?
            'namedParameters' : 'ecParameters';
});

const AlgorithmFactory = (paramType: any, modifier?: any) => {
    return ENCLOSURE(SEQUENCE({
        algorithm: OBJECT_IDENTIFIER,
        parameters: OPTIONAL(paramType)}), modifier);
};

const AlgorithmIdentifier = (() => {
    const DefaultAlgorithm = AlgorithmFactory(ANY);
    const Class = extend(ASN1Object, function (this: any, object: any) {
        if (this instanceof Class)
            Class.super.apply(this, arguments);
        else
            return DEFINE(object);
    }, {
        encode: function (this: any, format: any) {
            return new DefaultAlgorithm(this.object).encode(format);
        }
    }, {
        decode: function (this: any, source: any) {
            return new this(DefaultAlgorithm.decode(source).object);
        }
    });

    function DEFINE(algorithmSet: any) {
        return extend(ASN1Object, {
            object: {
                get: function (this: any) {
                    return this.item && this.item.object;
                },
                set: function (this: any, object: any) {
                    if (object) {
                        const ItemClass = algorithmSet[object.id];
                        if (!ItemClass) throw new Error('Algorithm not supported');
                        this.item = new ItemClass(object);
                    } else delete this.item;
                }
            },
            encode: function (this: any, format: any) {
                return this.item.encode(format);
            }
        }, {
            decode: function (this: any, source: any) {
                if (typeof source === 'string') source = PEM.decode(source, undefined, false);
                if (isBinary(source)) source = BER.decode(source);
                const ItemClass = algorithmSet[names[source.object[0].object]];
                if (ItemClass) {
                    const result = new this();
                    result.item = ItemClass.decode(source);
                    return result;
                } else throw new Error('Algorithm not supported');
            }
        });
    }
    return Class;
})();

const ECDHKeyAlgorithm = AlgorithmFactory(ECDHParameters, {
    encode: function (value: any) {
        let params;
        if (typeof value.namedCurve === 'string')
            params = attributes_security['namedCurve'][value.namedCurve];
        else
            params = {
                version: 1,
                fieldID: { fieldType: 'id-prime-Field', parameters: value.curve.p },
                curve: { a: value.curve.a, b: value.curve.b },
                base: { x: value.curve.x, y: value.curve.y },
                order: value.curve.q,
                cofactor: 1
            };
        return { algorithm: value.id, parameters: params };
    },
    decode: function (value: any) {
        const params = value.parameters;
        let result = algorithms[value.algorithm];
        if (typeof params === 'string' || params instanceof String) {
            result = { ...result, ...parameters[params as string] };
        } else if (typeof params === 'object') {
            result = { ...result, curve: {
                p: params.fieldID.parameters,
                a: params.curve.a,
                b: params.curve.b,
                x: params.base.x,
                y: params.base.y,
                q: params.order
            }};
        } else throw new Error('Invalid key paramters');
        return result;
    }
});

const GostKeyAlgorithm = AlgorithmFactory(GostR3410Parameters, {
    encode: function (value: any) {
        const paramName = value.namedCurve ? 'namedCurve' : 'namedParam';
        const sBox = (value.name.indexOf('-94') >= 0 || value.name.indexOf('-2001') >= 0 ||
                value.version === 1994 || value.version === 2001) ? value.sBox || 'D-A' :
        (value.name.indexOf('-512') >= 0 || value.length === 512) ? 'D-512' : 'D-256';
        return {
            algorithm: value.id,
            parameters: {
                publicKeyParamSet: attributes_security[paramName][value[paramName]],
                digestParamSet: attributes_security['sBox'][sBox],
                encryptionParamSet: value.encParams && value.encParams.sBox ?
                        attributes_security['sBox'][value.encParams.sBox] : undefined
            }
        };
    },
    decode: function (value: any) {
        const params = value.parameters;
        const algorithm = { ...algorithms[value.algorithm],
                ...parameters[params.publicKeyParamSet],
                ...parameters[params.digestParamSet] };
        if (params.encryptionParamSet)
            algorithm.encParams = parameters[params.encryptionParamSet];
        return algorithm;
    }
});

const AlgorithmWithNoParam = AlgorithmFactory(ANY, {
    encode: (value: any) => ({algorithm: value.id}),
    decode: (value: any) => algorithms[value.algorithm]
});

const AlgorithmWithNullParam = AlgorithmFactory(NULL, {
    encode: (value: any) => ({ algorithm: value.id, parameters: null }),
    decode: (value: any) => algorithms[value.algorithm]
});

const Gost341194DigestAlgorithm = AlgorithmFactory(GostR3411Parameters, {
    encode: function (value: any) {
        return {
            algorithm: value.id,
            parameters: attributes_security['sBox'][value.sBox || (value.hash && value.hash.sBox) || 'D-A']
        };
    },
    decode: function (value: any) {
        let algorithm = { ...algorithms[value.algorithm] };
        const parameter = parameters[value.parameters];
        if (algorithm.hash) algorithm.hash = { ...algorithm.hash, ...parameter };
        else algorithm = { ...algorithm, ...parameter };
        return algorithm;
    }
});

const KeyAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    ecdsa: ECDHKeyAlgorithm,
    noSignature: AlgorithmWithNullParam,
    rsaEncryption: AlgorithmWithNullParam,
    'id-sc-gostR3410-2001': ECDHKeyAlgorithm,
    'id-GostR3410-2001': GostKeyAlgorithm,
    'id-GostR3410-94': GostKeyAlgorithm,
    'id-GostR3410-2001DH': GostKeyAlgorithm,
    'id-GostR3410-94DH': GostKeyAlgorithm,
    'id-tc26-gost3410-12-256': GostKeyAlgorithm,
    'id-tc26-gost3410-12-512': GostKeyAlgorithm,
    'id-tc26-agreement-gost-3410-12-256': GostKeyAlgorithm,
    'id-tc26-agreement-gost-3410-12-512': GostKeyAlgorithm,
    'id-sc-gost28147-gfb': AlgorithmWithNoParam,
    'id-Gost28147-89': AlgorithmWithNoParam
});

const SignatureAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    noSignature: AlgorithmWithNullParam,
    rsaEncryption: AlgorithmWithNullParam,
    sha1withRSAEncryption: AlgorithmWithNullParam,
    sha256withRSAEncryption: AlgorithmWithNullParam,
    sha384withRSAEncryption: AlgorithmWithNullParam,
    sha512withRSAEncryption: AlgorithmWithNullParam,
    'ecdsa': AlgorithmWithNoParam,
    'ecdsa-with-SHA1': AlgorithmWithNoParam,
    'ecdsa-with-SHA256': AlgorithmWithNoParam,
    'ecdsa-with-SHA384': AlgorithmWithNoParam,
    'ecdsa-with-SHA512': AlgorithmWithNoParam,
    'id-GostR3410-94': AlgorithmWithNullParam,
    'id-GostR3410-2001': AlgorithmWithNullParam,
    'id-GostR3411-94-with-GostR3410-2001': AlgorithmWithNoParam,
    'id-GostR3411-94-with-GostR3410-94': AlgorithmWithNoParam,
    'id-tc26-gost3410-12-256': AlgorithmWithNullParam,
    'id-tc26-gost3410-12-512': AlgorithmWithNullParam,
    'id-tc26-signwithdigest-gost3410-12-94': AlgorithmWithNoParam,
    'id-tc26-signwithdigest-gost3410-12-256': AlgorithmWithNoParam,
    'id-tc26-signwithdigest-gost3410-12-512': AlgorithmWithNoParam,
    'id-sc-gostR3410-94': AlgorithmWithNullParam,
    'id-sc-gostR3410-2001': AlgorithmWithNullParam,
    'id-sc-gostR3411-94-with-gostR3410-94': AlgorithmWithNullParam,
    'id-sc-gostR3411-94-with-gostR3410-2001': AlgorithmWithNullParam
});

const DigestAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    sha1: AlgorithmWithNoParam,
    sha256: AlgorithmWithNullParam,
    sha384: AlgorithmWithNullParam,
    sha512: AlgorithmWithNullParam,
    'id-GostR3411-94': Gost341194DigestAlgorithm,
    'id-tc26-gost3411-94': Gost341194DigestAlgorithm,
    'id-tc26-gost3411-12-256': AlgorithmWithNullParam,
    'id-tc26-gost3411-12-512': AlgorithmWithNullParam,
    'id-sc-gostR3411-94': AlgorithmWithNoParam});

const Gost2814789Key = OCTET_STRING;
const Gost2814789MAC = OCTET_STRING;
const Gost2814789ParamSet = OBJECT_IDENTIFIER;
const Gost2814789IV = OCTET_STRING;

const Gost2814789Parameters = SEQUENCE({
    iv: Gost2814789IV,
    encryptionParamSet: Gost2814789ParamSet});

const Gost2814789KeyWrapParameters = SEQUENCE({
    encryptionParamSet: Gost2814789ParamSet,
    ukm: OPTIONAL(OCTET_STRING)});

const Gost2814789Algorithm = AlgorithmFactory(Gost2814789Parameters, {
    encode: function (value: any) {
        return { algorithm: value.id, parameters: {
            iv: value.iv,
            encryptionParamSet: attributes_security['sBox'][value.sBox || 'E-A']
        }};
    },
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm], ...parameters[value.parameters.encryptionParamSet] };
        algorithm.iv = value.parameters.iv;
        return algorithm;
    }
});

const SCGostAlgorithm = AlgorithmFactory(Gost2814789IV, {
    encode: (value: any) => ({ algorithm: value.id, parameters: value.iv }),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.iv = value.parameters || new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]);
        return algorithm;
    }
});

const GostKeyWrapAlgorithm = AlgorithmFactory(Gost2814789KeyWrapParameters, {
    encode: function (value: any) {
        return { algorithm: value.id, parameters: {
            encryptionParamSet: attributes_security['sBox'][value.sBox || 'E-A'],
            ukm: value.ukm
        }};
    },
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm], ...parameters[value.parameters.encryptionParamSet] };
        if (value.parameters.ukm) algorithm.ukm = value.parameters.ukm;
        return algorithm;
    }
});

const KeyWrapAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    'id-Gost28147-89-None-KeyWrap': GostKeyWrapAlgorithm,
    'id-Gost28147-89-CryptoPro-KeyWrap': GostKeyWrapAlgorithm});

const GostKeyAgreementAlgorithm = AlgorithmFactory(KeyWrapAlgorithmIdentifier, {
    encode: (value: any) => ({ algorithm: value.id, parameters: value.wrapping }),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.wrapping = value.parameters;
        return algorithm;
    }
});

const BaseEncryptionAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    'id-sc-gost28147-gfb': SCGostAlgorithm,
    'id-Gost28147-89': Gost2814789Algorithm});

const MessageAuthenticationCodeAlgorithm = (AlgorithmIdentifier as any)({
    'id-Gost28147-89-MAC': Gost2814789Parameters,
    'id-HMACGostR3411-94': Gost341194DigestAlgorithm,
    'id-tc26-hmac-gost-3411-12-256': Gost341194DigestAlgorithm,
    'id-tc26-hmac-gost-3411-12-512': Gost341194DigestAlgorithm,
    'hmacWithSHA1': AlgorithmWithNoParam,
    'hmacWithSHA224': AlgorithmWithNoParam,
    'hmacWithSHA256': AlgorithmWithNoParam,
    'hmacWithSHA384': AlgorithmWithNoParam,
    'hmacWithSHA512': AlgorithmWithNoParam,
    'id-sc-gost28147-mac': AlgorithmWithNoParam,
    'id-sc-hmacWithGostR3411': AlgorithmWithNoParam});

const PBKDF2params = SEQUENCE({
    salt: CHOICE({ specified: OCTET_STRING, otherSource: AlgorithmIdentifier }, (value: any) => isBinary(value) ? 'specified' : 'otherSource'),
    iterationCount: INTEGER,
    keyLength: OPTIONAL(INTEGER),
    prf: MessageAuthenticationCodeAlgorithm});

const PBKDF2Algorithm = AlgorithmFactory(PBKDF2params, {
    encode: (value: any) => ({ algorithm: value.id, parameters: {
        salt: value.salt, iterationCount: value.iterations, prf: value.hmac
    }}),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.salt = value.parameters.salt;
        algorithm.iterations = value.parameters.iterationCount;
        algorithm.hmac = value.parameters.prf;
        algorithm.hash = algorithm.hmac.hash;
        return algorithm;
    }
});

const KeyDerivationAlgorithmIdentifier = (AlgorithmIdentifier as any)({ 'PBKDF2': PBKDF2Algorithm });
const PBEParameter = SEQUENCE({ salt: OCTET_STRING, iterationCount: INTEGER });
const PBES1Algorithm = AlgorithmFactory(PBEParameter, {
    encode: (value: any) => ({ algorithm: value.id, parameters: {
        salt: value.derivation.salt, iterationCount: value.derivation.iterations
    }}),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.derivation = { ...algorithm.derivation, salt: value.parameters.salt, iterations: value.parameters.iterationCount };
        return algorithm;
    }
});

const PBES2params = SEQUENCE({ keyDerivationFunc: KeyDerivationAlgorithmIdentifier, encryptionScheme: BaseEncryptionAlgorithmIdentifier });
const PBES2Algorithm = AlgorithmFactory(PBES2params, {
    encode: (value: any) => ({ algorithm: value.id, parameters: { keyDerivationFunc: value.derivation, encryptionScheme: value.encryption }}),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.derivation = value.parameters.keyDerivationFunc;
        algorithm.encryption = value.parameters.encryptionScheme;
        return algorithm;
    }
});

const PBMAC1params = SEQUENCE({ keyDerivationFunc: KeyDerivationAlgorithmIdentifier, messageAuthScheme: MessageAuthenticationCodeAlgorithm });
const PasswordMACAlgorithm = AlgorithmFactory(PBMAC1params, {
    encode: (value: any) => ({ algorithm: value.id, parameters: { keyDerivationFunc: value.derivation, messageAuthScheme: value.hmac }}),
    decode: function (value: any) {
        const algorithm = { ...algorithms[value.algorithm] };
        algorithm.derivation = value.parameters.keyDerivationFunc;
        algorithm.hmac = value.parameters.messageAuthScheme;
        return algorithm;
    }
});

const PasswordMACAlgorithmIdentifier = (AlgorithmIdentifier as any)({ 'PBMAC1': PasswordMACAlgorithm });

const ContentEncryptionAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    'id-sc-gost28147-gfb': SCGostAlgorithm,
    'id-Gost28147-89': Gost2814789Algorithm,
    'pbeWithSHAAndAES128-CBC': PBES1Algorithm,
    'pbeWithSHAAndAES192-CBC': PBES1Algorithm,
    'pbeWithSHAAndAES256-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES128-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES192-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES256-CBC': PBES1Algorithm,
    'id-sc-pbeWithGost3411AndGost28147': PBES1Algorithm,
    'id-sc-pbeWithGost3411AndGost28147CFB': PBES1Algorithm,
    'pbeWithSHAAnd3-KeyTripleDES-CBC': PBES1Algorithm,
    'pbeWithSHAAnd2-KeyTripleDES-CBC': PBES1Algorithm,
    'pbeWithSHAAnd128BitRC2-CBC': PBES1Algorithm,
    'pbeWithSHAAnd40BitRC2-CBC': PBES1Algorithm,
    'pbeUnknownGost': PBES1Algorithm,
    'PBES2': PBES2Algorithm
});

const KeyEncryptionAlgorithmIdentifier = (AlgorithmIdentifier as any)({
    ecdsa: ECDHKeyAlgorithm,
    rsaEncryption: AlgorithmWithNullParam,
    'id-sc-gost28147-gfb': SCGostAlgorithm,
    'id-Gost28147-89': Gost2814789Algorithm,
    'id-sc-gostR3410-2001': ECDHKeyAlgorithm,
    'id-GostR3410-2001': GostKeyAlgorithm,
    'id-GostR3410-94': GostKeyAlgorithm,
    'id-tc26-gost3410-12-256': GostKeyAlgorithm,
    'id-tc26-gost3410-12-512': GostKeyAlgorithm,
    'id-GostR3410-94-CryptoPro-ESDH': GostKeyAgreementAlgorithm,
    'id-GostR3410-2001-CryptoPro-ESDH': GostKeyAgreementAlgorithm,
    'id-tc26-agreement-gost-3410-12-256': GostKeyAgreementAlgorithm,
    'id-tc26-agreement-gost-3410-12-512': GostKeyAgreementAlgorithm,
    'id-sc-r3410-ESDH-r3411kdf': AlgorithmWithNullParam,
    'id-Gost28147-89-None-KeyWrap': GostKeyWrapAlgorithm,
    'id-Gost28147-89-CryptoPro-KeyWrap': GostKeyWrapAlgorithm,
    'id-sc-cmsGostWrap': AlgorithmWithNoParam,
    'id-sc-cmsGost28147Wrap': AlgorithmWithNoParam,
    'pbeWithSHAAndAES128-CBC': PBES1Algorithm,
    'pbeWithSHAAndAES192-CBC': PBES1Algorithm,
    'pbeWithSHAAndAES256-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES128-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES192-CBC': PBES1Algorithm,
    'pbeWithSHA256AndAES256-CBC': PBES1Algorithm,
    'id-sc-pbeWithGost3411AndGost28147': PBES1Algorithm,
    'id-sc-pbeWithGost3411AndGost28147CFB': PBES1Algorithm,
    'pbeWithSHAAnd3-KeyTripleDES-CBC': PBES1Algorithm,
    'pbeWithSHAAnd2-KeyTripleDES-CBC': PBES1Algorithm,
    'pbeWithSHAAnd128BitRC2-CBC': PBES1Algorithm,
    'pbeWithSHAAnd40BitRC2-CBC': PBES1Algorithm,
    'pbeUnknownGost': PBES1Algorithm,
    'PBES2': PBES2Algorithm
});

const KeyData = ENCLOSURE;
const DHPublicKey = KeyData(BIT_STRING(ENCAPSULATES(INTEGER)), {
    encode: (value: any) => Int16.encode(swapBytes(value)),
    decode: (value: any) => swapBytes(Int16.decode(value))
});

const ECDHPublicKey = KeyData(BIT_STRING(ENCAPSULATES(OCTET_STRING)), {
    encode: function (value: any) {
        const r = new Uint8Array(value.byteLength + 1), d = new Uint8Array(swapBytes(value)), len = value.byteLength / 2;
        r[0] = 0x04;
        r.set(new Uint8Array(d.buffer, d.byteOffset + len, len), 1);
        r.set(new Uint8Array(d.buffer, d.byteOffset, len), len + 1);
        return r.buffer;
    },
    decode: function (this: any, value: ArrayBuffer) {
        assert((value.byteLength & 1) === 0);
        const d = new Uint8Array(value.byteLength - 1), len = d.byteLength / 2;
        d.set(new Uint8Array(value, len + 1, len), 0);
        d.set(new Uint8Array(value, 1, len), len);
        return swapBytes(d);
    }
});

const GostR3410PublicKey = BIT_STRING(ENCAPSULATES(OCTET_STRING));
const SubjectPublicKeyInfo = SEQUENCE({ algorithm: KeyAlgorithmIdentifier, subjectPublicKey: BIT_STRING }, 'PUBLIC KEY');

const GostSubjectPublicKeyInfo = ((PKTypes: any) => {
    return ENCLOSURE(ATTRIBUTE({ algorithm: KeyAlgorithmIdentifier, subjectPublicKey: ANY }, 'algorithm', 'subjectPublicKey')((algorithm: any) => PKTypes[algorithm.id]), {
        encode: (value: any) => ({ algorithm: value.algorithm, subjectPublicKey: value.buffer }),
        decode: (value: any) => ({ algorithm: value.algorithm, type: 'public', extractable: true, usages: ['verify', 'deriveKey', 'deriveBits'], buffer: value.subjectPublicKey })
    });
})({
    'id-sc-gostR3410-2001': ECDHPublicKey,
    'id-sc-gostR3410-94': DHPublicKey,
    'id-GostR3410-2001': GostR3410PublicKey,
    'id-GostR3410-94': GostR3410PublicKey,
    'id-tc26-gost3410-12-256': GostR3410PublicKey,
    'id-tc26-gost3410-12-512': GostR3410PublicKey
});

const PrivateKey = OCTET_STRING;
const DHPrivateKey = KeyData(PrivateKey(ENCAPSULATES(INTEGER)), {
    encode: (value: any) => SInt.encode(value, true),
    decode: (value: any) => SInt.decode(value, true)
});

const GostR3410KeyValueMask = OCTET_STRING;
const GostR3410KeyValueInfo = SEQUENCE({ keyValueMask: GostR3410KeyValueMask, keyValyePublicKey: OCTET_STRING });
const GostR3410PrivateKey = CHOICE({
    privateKey: PrivateKey(ENCAPSULATES(CHOICE({ keyValueMask: GostR3410KeyValueMask, keyValueInfo: GostR3410KeyValueInfo }, (value: any) => isBinary(value) ? 'keyValueMask' : 'keyValueInfo'))),
    keyValueMask: GostR3410KeyValueMask
}, (value: any) => value.enclosed ? 'keyValueMask' : 'privateKey');

const GostWrappedPrivateKey = ((PKTypes: any) => {
    return ATTRIBUTE({
        version: Version,
        privateKeyAlgorithm: KeyAlgorithmIdentifier,
        privateKeyWrapped: KeyData(PrivateKey(ENCAPSULATES(SEQUENCE({ keyData: INTEGER, keyMac: INTEGER }))), {
            encode: function (value: any) {
                const size = value.byteLength - 4;
                return { keyData: SInt.encode(new Uint8Array(value, 0, size)), keyMac: SInt.encode(new Uint8Array(value, size, 4)) };
            },
            decode: function (value: any) {
                const data = SInt.decode(value.keyData), mac = SInt.decode(value.keyMac), result = new Uint8Array(data.byteLength + mac.byteLength);
                result.set(new Uint8Array(data)); result.set(new Uint8Array(mac), data.byteLength);
                return result;
            }
        }),
        attributes: ANY
    }, 'privateKeyAlgorithm', 'attributes')((algorithm: any) =>
        OPTIONAL(CTX(0, IMPLICIT(Attributes({
            'id-sc-gostR3410-2001-publicKey': SET_OF_SINGLE(PKTypes[algorithm.id])
        })))));
})({
    'id-sc-gostR3410-2001': ECDHPublicKey, 'id-sc-gostR3410-94': DHPublicKey, 'id-GostR3410-2001': GostR3410PublicKey, 'id-GostR3410-94': GostR3410PublicKey,
    'id-GostR3410-2001DH': GostR3410PublicKey, 'id-GostR3410-94DH': GostR3410PublicKey, 'id-tc26-gost3410-12-256': GostR3410PublicKey,
    'id-tc26-gost3410-12-512': GostR3410PublicKey, 'id-tc26-agreement-gost-3410-12-256': GostR3410PublicKey, 'id-tc26-agreement-gost-3410-12-512': GostR3410PublicKey
});

const PrivateKeyInfo = SEQUENCE({ version: Version, privateKeyAlgorithm: KeyAlgorithmIdentifier, privateKey: PrivateKey, attributes: OPTIONAL(CTX(0, IMPLICIT(Attributes))) }, 'PRIVATE KEY');
const PrivateKeyAlgorithmIdentifier = KeyAlgorithmIdentifier;
const PublicKey = BIT_STRING;
const OneAsymmetricKey = SEQUENCE({ version: Version, privateKeyAlgorithm: PrivateKeyAlgorithmIdentifier, privateKey: PrivateKey, attributes: OPTIONAL(CTX(0, IMPLICIT(Attributes))), publicKey: OPTIONAL(CTX(1, IMPLICIT(PublicKey))) });
const AsymmetricKeyPackage = SEQUENCE_OF(OneAsymmetricKey);

const GostPrivateKeyInfo = ((PKTypes: any) => {
    return ENCLOSURE(ATTRIBUTE({ version: Version, privateKeyAlgorithm: KeyAlgorithmIdentifier, privateKey: ANY, attributes: OPTIONAL(CTX(0, IMPLICIT(Attributes))) }, 'privateKeyAlgorithm', 'privateKey')((algorithm: any) => PKTypes[algorithm.id]), {
        encode: (value: any) => ({ version: 0, privateKeyAlgorithm: value.algorithm, privateKey: value.buffer }),
        decode: (value: any) => ({ algorithm: value.privateKeyAlgorithm, type: 'private', extractable: true, usages: ['sign', 'deriveKey', 'deriveBits'], buffer: isBinary(value.privateKey) ? value.privateKey : value.privateKey.keyValueMask })
    });
})({
    'id-sc-gostR3410-2001': DHPrivateKey, 'id-sc-gostR3410-94': DHPrivateKey, 'id-GostR3410-2001': GostR3410PrivateKey, 'id-GostR3410-94': GostR3410PrivateKey,
    'id-GostR3410-2001DH': GostR3410PrivateKey, 'id-GostR3410-94DH': GostR3410PrivateKey, 'id-tc26-gost3410-12-256': GostR3410PrivateKey,
    'id-tc26-gost3410-12-512': GostR3410PrivateKey, 'id-tc26-agreement-gost-3410-12-256': GostR3410PrivateKey, 'id-tc26-agreement-gost-3410-12-512': GostR3410PrivateKey
});

const KeyEncryptedData = OCTET_STRING;
const EncryptedPrivateKeyInfo = SEQUENCE({ encryptionAlgorithm: KeyEncryptionAlgorithmIdentifier, encryptedData: KeyEncryptedData }, 'ENCRYPTED PRIVATE KEY');
const UniqueIdentifier = BIT_STRING;
const CertificateSerialNumber = INTEGER;
const BasicConstraints = SEQUENCE({ cA: DEFAULT(BOOLEAN, false), pathLenConstraint: OPTIONAL(INTEGER) });
const KeyUsage = BIT_STRING({ digitalSignature: 0, nonRepudiation: 1, keyEncipherment: 2, dataEncipherment: 3, keyAgreement: 4, keyCertSign: 5, cRLSign: 6, encipherOnly: 7, decipherOnly: 8 });
const KeyPurposeId = OBJECT_IDENTIFIER;
const ExtKeyUsageSyntax = SEQUENCE_OF(KeyPurposeId);
const KeyIdentifier = OCTET_STRING;
const OtherName = SEQUENCE({ type: OBJECT_IDENTIFIER, value: CTX(0, EXPLICIT(ANY)) });
const EDIPartyName = SEQUENCE({ nameAssigner: OPTIONAL(CTX(0, IMPLICIT(DirectoryString))), partyName: OPTIONAL(CTX(1, IMPLICIT(DirectoryString))) });
const ORAddress = SEQUENCE({});
const GeneralName = CHOICE({
    otherName: CTX(0, IMPLICIT(OtherName)), rfc822Name: CTX(1, IMPLICIT(DirectoryString)), dNSName: CTX(2, IMPLICIT(DirectoryString)), x400Address: CTX(3, IMPLICIT(ORAddress)),
    directoryName: CTX(4, EXPLICIT(Name)), ediPartyName: CTX(5, IMPLICIT(EDIPartyName)), uniformResourceIdentifier: CTX(6, IMPLICIT(DirectoryString)), iPAddress: CTX(7, IMPLICIT(OCTET_STRING)), registeredID: CTX(8, IMPLICIT(OBJECT_IDENTIFIER))
}, (value: any) => typeof value === 'string' || value instanceof String ? (value.indexOf('@') >= 0 ? 'rfc822Name' : 'dNSName') : isBinary(value) ? 'iPAddress' : 'directoryName');
const GeneralNames = SEQUENCE_OF(GeneralName);
const AuthorityKeyIdentifier = SEQUENCE({ keyIdentifier: OPTIONAL(CTX(0, IMPLICIT(KeyIdentifier))), authorityCertIssuer: OPTIONAL(CTX(1, IMPLICIT(GeneralNames))), authorityCertSerialNumber: OPTIONAL(CTX(2, IMPLICIT(CertificateSerialNumber))) });
const PrivateKeyUsagePeriod = SEQUENCE({ notBefore: OPTIONAL(CTX(0, IMPLICIT(GeneralizedTime))), notAfter: OPTIONAL(CTX(1, IMPLICIT(GeneralizedTime))) });
const CertPolicyId = OBJECT_IDENTIFIER;
const PolicyQualifierId = OBJECT_IDENTIFIER;
const PolicyQualifierInfo = SEQUENCE({ policyQualifierId: PolicyQualifierId, qualifier: ANY });
const PolicyInformation = SEQUENCE({ policyIdentifier: CertPolicyId, policyQualifiers: OPTIONAL(SEQUENCE_OF(PolicyQualifierInfo)) });
const PolicyMapping = SEQUENCE({ issuerDomainPolicy: CertPolicyId, subjectDomainPolicy: CertPolicyId });
const BaseDistance = INTEGER;
const GeneralSubtree = SEQUENCE({ base: GeneralName, minimum: DEFAULT(CTX(0, IMPLICIT(BaseDistance)), 0), maximum: OPTIONAL(CTX(1, IMPLICIT(BaseDistance))) });
const GeneralSubtrees = SEQUENCE_OF(GeneralSubtree);
const NameConstraints = SEQUENCE({ permittedSubtrees: OPTIONAL(CTX(0, IMPLICIT(GeneralSubtrees))), excludedSubtrees: OPTIONAL(CTX(1, IMPLICIT(GeneralSubtrees))) });
const SkipCerts = INTEGER;
const PolicyConstraints = SEQUENCE({ requireExplicitPolicy: OPTIONAL(CTX(0, IMPLICIT(SkipCerts))), inhibitPolicyMapping: OPTIONAL(CTX(1, IMPLICIT(SkipCerts))) });
const ReasonFlags = BIT_STRING({ unused: 0, keyCompromise: 1, cACompromise: 2, affiliationChanged: 3, superseded: 4, cessationOfOperation: 5, certificateHold: 6, privilegeWithdrawn: 7, aACompromise: 8 });
const DistributionPointName = CHOICE({ fullName: CTX(0, IMPLICIT(GeneralNames)), nameRelativeToCRLIssuer: CTX(1, IMPLICIT(RelativeDistinguishedName)) }, (value: any) => value instanceof Array ? 'fullName' : 'nameRelativeToCRLIssuer');
const DistributionPoint = SEQUENCE({ distributionPoint: OPTIONAL(CTX(0, EXPLICIT(DistributionPointName))), reasons: OPTIONAL(CTX(1, IMPLICIT(ReasonFlags))), cRLIssuer: OPTIONAL(CTX(2, IMPLICIT(GeneralNames))) });
const CRLDistributionPoints = SEQUENCE_OF(DistributionPoint);
const FreshestCRL = CRLDistributionPoints;
const AccessDescription = SEQUENCE({ accessMethod: OBJECT_IDENTIFIER, accessLocation: GeneralName });

const ExtensionFactory = (typeSet: any, defaultCritical?: any) => {
    const Attr = ATTRIBUTE({ extnID: OBJECT_IDENTIFIER, critical: DEFAULT(BOOLEAN, false), extnValue: (type: any) => OCTET_STRING(ENCAPSULATES(type)) }, 'extnID', 'extnValue');
    const Class = extend(Attr(typeSet), {
        object: {
            get: function (this: any) {
                const value = this._get(Class.super, 'object');
                if (value && typeof value.extnValue === 'object') this.defineValue(value.extnValue);
                return value;
            },
            set: function (this: any, object: any) {
                this._set(Class.super, 'object', object);
                if (object && object.extnValue) {
                    if (object.extnValue.critical !== undefined) this.critical = object.extnValue.critical;
                    else if (this.critical === undefined && defaultCritical) this.critical = defaultCritical(this.extnID, object.extnValue);
                }
            }
        },
        extnValue: {
            get: function (this: any) {
                const value = this._get(Class.super, 'extnValue');
                if (typeof value === 'object') this.defineValue(value);
                return value;
            },
            set: function (this: any, object: any) {
                this._set(Class.super, 'extnValue', object);
                if (object) {
                    if (object.critical !== undefined) this.critical = object.critical;
                    else if (this.critical === undefined && defaultCritical) this.critical = defaultCritical(this.extnID, object);
                }
            }
        },
        defineValue: function (this: any, value: any) {
            if (typeof value === 'object' && value !== null) {
                if (!getOwnPropertyDescriptor(value, 'critical')) {
                    const self = this;
                    defineProperty(value, 'critical', { get: () => self.critical, set: (v: any) => { self.critical = v; }, enumerable: true, configurable: false });
                }
            }
        }
    });
    return Class;
};

const IssuerSignTool = SEQUENCE({ signTool: UTF8String, cATool: UTF8String, signToolCert: UTF8String, cAToolCert: UTF8String });
const Extensions = SEQUENCE_OF(ExtensionFactory, { typeName: 'extnID', valueName: 'extnValue' });
const CertExtensions = (Extensions as any)({
    authorityKeyIdentifier: AuthorityKeyIdentifier, subjectKeyIdentifier: KeyIdentifier, keyUsage: KeyUsage, privateKeyUsagePeriod: PrivateKeyUsagePeriod,
    certificatePolicies: SEQUENCE_OF(PolicyInformation), policyMappings: SEQUENCE_OF(PolicyMapping), subjectAltName: GeneralNames, issuerAltName: GeneralNames,
    subjectDirectoryAttributes: AttributeSequence, basicConstraints: BasicConstraints, nameConstraints: NameConstraints, policyConstraints: PolicyConstraints,
    extKeyUsage: ExtKeyUsageSyntax, cRLDistributionPoints: CRLDistributionPoints, inhibitAnyPolicy: SkipCerts, freshestCRL: FreshestCRL,
    authorityInfoAccess: SEQUENCE_OF(AccessDescription), subjectInfoAccess: SEQUENCE_OF(AccessDescription), subjectSignTool: UTF8String, issuerSignTool: IssuerSignTool
}, (id: string, value: any) => id === 'keyUsage' || (id === 'basicConstraints' && value.pathLenConstraint === undefined));

const ECDHSignature = SEQUENCE({ r: INTEGER, s: INTEGER });
const GostR3410Signature = ANY;
const GostSignature = ECDHSignature;

const TBSCertificate = COMBINE(SEQUENCE({
    version: CTX(0, EXPLICIT(Version)), serialNumber: CertificateSerialNumber, signature: SignatureAlgorithmIdentifier, issuer: Name, validity: Validity, subject: Name, subjectPublicKeyInfo: SubjectPublicKeyInfo,
    issuerUniqueID: OPTIONAL(CTX(1, IMPLICIT(UniqueIdentifier))), subjectUniqueID: OPTIONAL(CTX(2, IMPLICIT(UniqueIdentifier))), extensions: OPTIONAL(CTX(3, EXPLICIT(CertExtensions)))
}));
const Certificate = SEQUENCE({ tbsCertificate: TBSCertificate, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING }, 'CERTIFICATE');

const ExtensionRequest = CertExtensions;
const CRIAttributes = (Attributes as any)({
    challengePassword: SET_OF_SINGLE(DirectoryString), extensionRequest: SET_OF_SINGLE(ExtensionRequest),
    msCertExtensions: SET_OF_SINGLE(CertExtensions), extendedCertificateAttributes: SET_OF_SINGLE(Attributes)
});
const CertificationRequestInfo = COMBINE(SEQUENCE({ version: INTEGER, subject: Name, subjectPublicKeyInfo: SubjectPublicKeyInfo, attributes: CTX(0, IMPLICIT(CRIAttributes)) }));
const CertificationRequest = SEQUENCE({ requestInfo: CertificationRequestInfo, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING }, 'CERTIFICATE REQUEST');

const CRLNumber = INTEGER;
const CRLReason = ENUMERATED({ unspecified: 0, keyCompromise: 1, cACompromise: 2, affiliationChanged: 3, superseded: 4, cessationOfOperation: 5, certificateHold: 6, removeFromCRL: 8, privilegeWithdrawn: 9, aACompromise: 10 });
const IssuingDistributionPoint = SEQUENCE({
    distributionPoint: OPTIONAL(CTX(0, EXPLICIT(DistributionPointName))), onlyContainsUserCerts: DEFAULT(CTX(1, IMPLICIT(BOOLEAN)), false),
    onlyContainsCACerts: DEFAULT(CTX(2, IMPLICIT(BOOLEAN)), false), onlySomeReasons: OPTIONAL(CTX(3, IMPLICIT(ReasonFlags))),
    indirectCRL: DEFAULT(CTX(4, IMPLICIT(BOOLEAN)), false), onlyContainsAttributeCerts: DEFAULT(CTX(5, IMPLICIT(BOOLEAN)), false)
});
const CLRExtensions = (Extensions as any)({
    authorityKeyIdentifier: AuthorityKeyIdentifier, issuerAltName: GeneralNames, cRLNumber: CRLNumber, deltaCRLIndicator: CRLNumber,
    issuingDistributionPoint: IssuingDistributionPoint, freshestCRL: FreshestCRL
}, (id: string) => id === 'cRLNumber');
const CLREntryExtensions = (Extensions as any)({ cRLReason: CRLReason, instructionCode: OBJECT_IDENTIFIER, invalidityDate: GeneralizedTime, certificateIssuer: GeneralNames });
const TBSCertList = COMBINE(SEQUENCE({
    version: OPTIONAL(Version), signature: SignatureAlgorithmIdentifier, issuer: Name, thisUpdate: Time, nextUpdate: OPTIONAL(Time),
    revokedCertificates: OPTIONAL(SEQUENCE_OF(SEQUENCE({ userCertificate: CertificateSerialNumber, revocationDate: Time, crlEntryExtensions: OPTIONAL(CLREntryExtensions) }))),
    crlExtensions: OPTIONAL(CTX(0, EXPLICIT(CLRExtensions)))
}));
const CertificateList = SEQUENCE({ tbsCertList: TBSCertList, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING }, 'CRL');

const AttCertVersion = INTEGER;
const ObjectDigestInfo = SEQUENCE({ digestedObjectType: ENUMERATED({ publicKey: 0, publicKeyCert: 1, otherObjectTypes: 2 }), otherObjectTypeID: OPTIONAL(OBJECT_IDENTIFIER), digestAlgorithm: DigestAlgorithmIdentifier, objectDigest: BIT_STRING });
const IssuerSerial = SEQUENCE({ issuer: GeneralNames, serial: CertificateSerialNumber, issuerUID: OPTIONAL(UniqueIdentifier) });
const V2Form = SEQUENCE({ issuerName: OPTIONAL(GeneralNames), baseCertificateID: OPTIONAL(CTX(0, IMPLICIT(IssuerSerial))), objectDigestInfo: OPTIONAL(CTX(1, IMPLICIT(ObjectDigestInfo))) });
const TargetCert = SEQUENCE({ targetCertificate: IssuerSerial, targetName: OPTIONAL(GeneralName), certDigestInfo: OPTIONAL(ObjectDigestInfo) });
const Target = CHOICE({ targetName: CTX(0, EXPLICIT(GeneralName)), targetGroup: CTX(1, EXPLICIT(GeneralName)), targetCert: CTX(2, IMPLICIT(TargetCert)) });
const Targets = SEQUENCE_OF(Target);
const AttCertExtensions = (Extensions as any)({ auditIdentity: OCTET_STRING, targetInformation: Targets, authorityKeyIdentifier: AuthorityKeyIdentifier, authorityInfoAccess: SEQUENCE_OF(AccessDescription), cRLDistributionPoints: CRLDistributionPoints, noRevAvail: NULL }, (id: string) => id === 'auditIdentity' || id === 'targetInformation');
const Holder = SEQUENCE({ baseCertificateID: OPTIONAL(CTX(0, IMPLICIT(IssuerSerial))), entityName: OPTIONAL(CTX(1, IMPLICIT(GeneralNames))), objectDigestInfo: OPTIONAL(CTX(2, IMPLICIT(ObjectDigestInfo))) });
const AttCertIssuer = CHOICE({ v1Form: GeneralNames, v2Form: CTX(0, IMPLICIT(V2Form)) }, 'v2Form');
const AttCertValidityPeriod = SEQUENCE({ notBeforeTime: GeneralizedTime, notAfterTime: GeneralizedTime });
const SvceAuthInfo = SEQUENCE({ service: GeneralName, ident: GeneralName, authInfo: OPTIONAL(OCTET_STRING) });
const RoleSyntax = SEQUENCE({ roleAuthority: OPTIONAL(CTX(0, IMPLICIT(GeneralNames))), roleName: CTX(1, EXPLICIT(GeneralName)) });
const ClassList = BIT_STRING({ unmarked: 0, unclassified: 1, restricted: 2, confidential: 3, secret: 4, topSecret: 5 });
const SecurityCategory = SEQUENCE({ type: CTX(0, IMPLICIT(OBJECT_IDENTIFIER)), value: CTX(1, IMPLICIT(ANY)) });
const Clearance = SEQUENCE({ policyId: CTX(0, IMPLICIT(OBJECT_IDENTIFIER)), classList: DEFAULT(CTX(1, IMPLICIT(ClassList)), ['unclassified']), securityCategories: OPTIONAL(CTX(2, IMPLICIT(SET_OF(SecurityCategory)))) });
const IetfAttrSyntax = SEQUENCE({ policyAuthority: OPTIONAL(CTX(0, IMPLICIT(GeneralNames))), values: SEQUENCE_OF(CHOICE({ octets: OCTET_STRING, oid: OBJECT_IDENTIFIER, string: UTF8String }, (value: any) => isBinary(value) ? 'octets' : (identifiers[value] ? 'oid' : 'string'))) });

const AttributeCertificateInfo = COMBINE(SEQUENCE({
    version: AttCertVersion, holder: Holder, issuer: AttCertIssuer, signature: SignatureAlgorithmIdentifier, serialNumber: CertificateSerialNumber, attrCertValidityPeriod: AttCertValidityPeriod,
    attributes: AttributeSequence({ authenticationInfo: SET_OF(SvceAuthInfo), accessIdentity: SET_OF(SvceAuthInfo), chargingIdentity: SET_OF_SINGLE(IetfAttrSyntax), group: SET_OF_SINGLE(IetfAttrSyntax), role: SET_OF(RoleSyntax), clearance: SET_OF(Clearance) }),
    issuerUniqueID: OPTIONAL(UniqueIdentifier), extensions: OPTIONAL(AttCertExtensions)
}));
const AttributeCertificate = SEQUENCE({ acinfo: AttributeCertificateInfo, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING }, 'ATTRIBUTE CERTIFICATE');

const EncryptedKey = OCTET_STRING;
const EncryptedContent = OCTET_STRING;
const SubjectKeyIdentifier_CMS = OCTET_STRING;
const UserKeyingMaterial = OCTET_STRING;
const ECCCMSSharedInfo = SEQUENCE({ keyInfo: KeyWrapAlgorithmIdentifier, entityUInfo: OPTIONAL(CTX(0, EXPLICIT(OCTET_STRING))), suppPubInfo: CTX(2, EXPLICIT(OCTET_STRING)) });

const Gost2814789EncryptedKey = ENCLOSURE(SEQUENCE({ encryptedKey: Gost2814789Key, maskKey: OPTIONAL(CTX(0, IMPLICIT(Gost2814789Key))), macKey: Gost2814789MAC }), {
    encode: function (value: any) {
        const encryptedKey = new Uint8Array(new Uint8Array(value, 0, 32)).buffer, macKey = new Uint8Array(new Uint8Array(value, 32, 4)).buffer;
        return { encryptedKey: encryptedKey, macKey: macKey };
    },
    decode: function (value: any) {
        const encryptedKey = value.encryptedKey, maskKey = value.maskKey, macKey = value.macKey;
        if (maskKey) {
            const m = new Int32Array(maskKey), k = new Int32Array(encryptedKey);
            for (let i = 0, n = m.length / k.length; i < n; i++) {
                for (let j = 0, l = k.length; j < l; j++)
                    k[j] = (k[j] + m[l * i + j]) & 0xffffffff;
            }
        }
        const result = new Uint8Array(encryptedKey.byteLength + macKey.byteLength);
        result.set(new Uint8Array(encryptedKey), 0);
        result.set(new Uint8Array(macKey), 32);
        return result.buffer;
    }
});

const GostR3410TransportParameters = SEQUENCE({ encryptionParamSet: Gost2814789ParamSet, ephemeralPublicKey: OPTIONAL(CTX(0, IMPLICIT(GostSubjectPublicKeyInfo))), ukm: OCTET_STRING });
const GostR3410KeyTransport = ENCLOSURE(SEQUENCE({ sessionEncryptedKey: Gost2814789EncryptedKey, transportParameters: OPTIONAL(CTX(0, IMPLICIT(GostR3410TransportParameters))) }), {
    encode: (value: any) => ({ sessionEncryptedKey: value.sessionEncryptedKey, transportParameters: { encryptionParamSet: attributes_security['sBox'][value.algorithm.wrapping.sBox || 'E-A'], ephemeralPublicKey: value.algorithm['public'], ukm: value.algorithm.ukm } }),
    decode: (value: any) => ({ algorithm: { wrapping: parameters[value.transportParameters.encryptionParamSet], ukm: value.transportParameters.ukm, 'public': value.transportParameters.ephemeralPublicKey }, sessionEncryptedKey: value.sessionEncryptedKey })
});
const SCGostKeyTransport = ENCLOSURE(SEQUENCE({ sessionEncryptedKey: Gost2814789EncryptedKey, ukm: SEQUENCE({ ephemeralPublicKey: GostSubjectPublicKeyInfo, addedukm: OPTIONAL(CTX(0, EXPLICIT(UserKeyingMaterial))) }) }), {
    encode: (value: any) => ({ sessionEncryptedKey: value.sessionEncryptedKey, ukm: { ephemeralPublicKey: value.algorithm['public'], addedukm: value.algorithm.ukm } }),
    decode: (value: any) => ({ algorithm: { ukm: value.ukm.addedukm, 'public': value.ukm.ephemeralPublicKey }, sessionEncryptedKey: value.sessionEncryptedKey })
});

const GostEncryptedKey = ((typeSet: any) => (algorithm: any) => { const type = typeSet[algorithm.id]; return type ? ENCAPSULATES(type) : ANY; })({
    'id-sc-gostR3410-2001': SCGostKeyTransport, 'id-sc-gostR3410-94': SCGostKeyTransport, 'id-GostR3410-2001': GostR3410KeyTransport, 'id-GostR3410-94': GostR3410KeyTransport, 'id-tc26-gost3410-12-256': GostR3410KeyTransport, 'id-tc26-gost3410-12-512': GostR3410KeyTransport,
    'id-GostR3410-94-CryptoPro-ESDH': Gost2814789EncryptedKey, 'id-GostR3410-2001-CryptoPro-ESDH': Gost2814789EncryptedKey, 'id-tc26-agreement-gost-3410-12-256': Gost2814789EncryptedKey, 'id-tc26-agreement-gost-3410-12-512': Gost2814789EncryptedKey, 'id-sc-r3410-ESDH-r3411kdf': Gost2814789EncryptedKey,
    'id-Gost28147-89-None-KeyWrap': Gost2814789EncryptedKey, 'id-Gost28147-89-CryptoPro-KeyWrap': Gost2814789EncryptedKey, 'id-sc-cmsGostWrap': Gost2814789EncryptedKey, 'id-sc-cmsGost28147Wrap': Gost2814789EncryptedKey
});

const GostKeyContainerContentAttributes = BIT_STRING({ kccaSoftPassword: 0, kccaReservePrimary: 1, kccaPrimaryKeyAbsent: 2, kccaFKCShared: 3 });
const GostPrivateKeyAttributes = BIT_STRING({ pkaExportable: 0, pkaUserProtect: 1, pkaExchange: 2, pkaEphemeral: 3, pkaNonCachable: 4, pkaDhAllowed: 5 });
const GostPrivateKeyParameters = SEQUENCE({ attributes: OPTIONAL(GostPrivateKeyAttributes), privateKeyAlgorithm: OPTIONAL(CTX(0, IMPLICIT(KeyAlgorithmIdentifier))) });
const CertificateLink = SEQUENCE({ path: IA5String, hmac: Gost2814789MAC });
const PasswordPolicy = AlgorithmIdentifier;
const GostKeyContainerContent = SEQUENCE({
    containerAlgoritmIdentifier: OPTIONAL(CTX(0, IMPLICIT(AlgorithmIdentifier))), containerName: OPTIONAL(IA5String), attributes: GostKeyContainerContentAttributes, primaryPrivateKeyParameters: GostPrivateKeyParameters, hmacPassword: OPTIONAL(CTX(2, IMPLICIT(Gost2814789MAC))), secondaryEncryptedPrivateKey: OPTIONAL(CTX(3, IMPLICIT(Gost2814789EncryptedKey))), secondaryPrivateKeyParameters: OPTIONAL(CTX(4, IMPLICIT(GostPrivateKeyParameters))), primaryCertificate: OPTIONAL(CTX(5, IMPLICIT(OCTET_STRING(ENCAPSULATES(Certificate))))), secondaryCertificate: OPTIONAL(CTX(6, IMPLICIT(OCTET_STRING(ENCAPSULATES(Certificate))))), encryptionContainerName: OPTIONAL(CTX(7, IMPLICIT(IA5String))), primaryCertificateLink: OPTIONAL(CTX(8, IMPLICIT(CertificateLink))), secondaryCertificateLink: OPTIONAL(CTX(9, IMPLICIT(CertificateLink))), primaryFP: OPTIONAL(CTX(10, IMPLICIT(OCTET_STRING))), secondaryFP: OPTIONAL(CTX(11, IMPLICIT(OCTET_STRING))), passwordPolicy: OPTIONAL(PasswordPolicy), containerSecurityLevel: OPTIONAL(INTEGER),
    extensions: OPTIONAL(CTX(12, IMPLICIT(Extensions({ keyValidity: SEQUENCE({ notBefore: OPTIONAL(CTX(0, IMPLICIT(GeneralizedTime))), notAfter: OPTIONAL(CTX(1, IMPLICIT(GeneralizedTime))) }) })))), secondaryEncryptionContainerName: OPTIONAL(CTX(13, IMPLICIT(IA5String)))
});
const GostKeyContainer = SEQUENCE({ keyContainerContent: GostKeyContainerContent, hmacKeyContainerContent: Gost2814789MAC });
const GostKeyContainerName = SEQUENCE({ containerName: IA5String, extElem1: OPTIONAL(ANY) });
const GostPrivateKeys = SEQUENCE({ primaryKey: Gost2814789Key, secondaryKey: OPTIONAL(Gost2814789Key), hmacKey: OPTIONAL(Gost2814789MAC) });
const GostPrivateMasks = SEQUENCE({ mask: Gost2814789Key, randomStatus: OCTET_STRING, hmacRandom: Gost2814789MAC });

const ViPNetKeyInfo = SEQUENCE({
    keyClass: INTEGER, keyType: INTEGER, algorithm: OPTIONAL(CTX(0, EXPLICIT(KeyAlgorithmIdentifier))), serialNumber: OPTIONAL(CTX(1, EXPLICIT(OCTET_STRING))), addSerialNumber: OPTIONAL(CTX(2, EXPLICIT(OCTET_STRING))), certSerialNumber: OPTIONAL(CTX(3, EXPLICIT(OCTET_STRING))), subjectUID: OPTIONAL(CTX(4, EXPLICIT(OCTET_STRING))), recipientUID: OPTIONAL(CTX(5, EXPLICIT(OCTET_STRING))),
    validity: OPTIONAL(CTX(6, EXPLICIT(CHOICE({ validity: Validity, keyValidity: SEQUENCE({ notBefore: OPTIONAL(CTX(0, IMPLICIT(GeneralizedTime))), notAfter: OPTIONAL(CTX(1, IMPLICIT(GeneralizedTime))) }) }, () => 'keyValidity')))), keyUID: OPTIONAL(CTX(7, EXPLICIT(BIT_STRING))), flags: OPTIONAL(CTX(10, EXPLICIT(INTEGER)))
});
const ViPNetInfo = SEQUENCE({ version: INTEGER, keyInfo: ViPNetKeyInfo, defenceKeyInfo: ViPNetKeyInfo, certificate: OPTIONAL(CTX(0, EXPLICIT(Certificate))), publicKey: OPTIONAL(CTX(1, EXPLICIT(OCTET_STRING))) });

const CMSVersion = INTEGER;
const ContentType = OBJECT_IDENTIFIER;
const SigningTime = Time;
const SubjectKeyIdentifier_CMS2 = OCTET_STRING;
const Digest = OCTET_STRING;
const MessageAuthenticationCode = OCTET_STRING;
const BodyPartID = INTEGER;
const BodyPartPath = SEQUENCE_OF(BodyPartID);
const CMCUnsignedData = SEQUENCE({ bodyPartPath: BodyPartPath, identifier: OBJECT_IDENTIFIER, content: ANY });
const SignedAttributes = Attributes({ contentType: SET_OF_SINGLE(ContentType), signingTime: SET_OF_SINGLE(SigningTime), messageDigest: SET_OF_SINGLE(OCTET_STRING) });

let Countersignature: any;
const UnsignedAttributes = (Attributes as any)((type: any) => ({ countersignature: SET_OF(Countersignature), unsignedData: SET_OF(CMCUnsignedData) })[type]);

const AuthAttributes = SignedAttributes;
const UnauthAttributes = Attributes;
const UnprotectedAttributes = Attributes;
const IssuerAndSerialNumber = SEQUENCE({ issuer: Name, serialNumber: CertificateSerialNumber });
const SignerIdentifier = CHOICE({ issuerAndSerialNumber: IssuerAndSerialNumber, subjectKeyIdentifier: CTX(0, IMPLICIT(SubjectKeyIdentifier_CMS2)) }, (value: any) => isBinary(value) ? 'subjectKeyIdentifier' : 'issuerAndSerialNumber');
const SignerInfo = SEQUENCE({ version: CMSVersion, sid: SignerIdentifier, digestAlgorithm: DigestAlgorithmIdentifier, signedAttrs: OPTIONAL(CTX(0, IMPLICIT(SignedAttributes))), signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: OCTET_STRING, unsignedAttrs: OPTIONAL(CTX(1, IMPLICIT(UnsignedAttributes))) });
Countersignature = SignerInfo;

const SignerInfos = SET_OF(SignerInfo);
const DigestAlgorithmIdentifiers = SET_OF(DigestAlgorithmIdentifier);
const AttributeCertificateV2 = AttributeCertificate;
const ExtendedCertificateInfo = COMBINE(SEQUENCE({ version: CMSVersion, certificate: Certificate, attributes: UnauthAttributes }));
const ExtendedCertificate = SEQUENCE({ extendedCertificateInfo: ExtendedCertificateInfo, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING });
const OtherCertificateFormat = SEQUENCE({ otherCertFormat: OBJECT_IDENTIFIER, otherCert: ANY });
const AttributeCertificateInfoV1 = COMBINE(SEQUENCE({ version: INTEGER, subject: CHOICE({ baseCertificateID: CTX(0, IMPLICIT(IssuerSerial)), subjectName: CTX(1, IMPLICIT(GeneralNames)) }, (value: any) => value.issuer ? 'baseCertificateID' : 'subjectName'), issuer: GeneralNames, signature: SignatureAlgorithmIdentifier, serialNumber: CertificateSerialNumber, attCertValidityPeriod: AttCertValidityPeriod, attributes: AttributeSequence, issuerUniqueID: OPTIONAL(UniqueIdentifier), extensions: OPTIONAL(CertExtensions) }));
const AttributeCertificateV1 = SEQUENCE({ acInfo: AttributeCertificateInfoV1, signatureAlgorithm: SignatureAlgorithmIdentifier, signatureValue: BIT_STRING });
const EncapsulatedContentInfo = SEQUENCE({ eContentType: ContentType, eContent: OPTIONAL(CTX(0, EXPLICIT(OCTET_STRING))) });
const CertificateChoices = CHOICE({ certificate: Certificate, extendedCertificate: CTX(0, IMPLICIT(ExtendedCertificate)), v1AttrCert: CTX(1, IMPLICIT(AttributeCertificateV1)), v2AttrCert: CTX(2, IMPLICIT(AttributeCertificateV2)), other: CTX(3, IMPLICIT(OtherCertificateFormat)) }, (value: any) => value.holder ? 'v2AttrCert' : value.certificate ? 'certificate' : (value.otherCertFormat ? 'other' : 'certificate'));
const OtherRevocationInfoFormat = SEQUENCE({ otherRevInfoFormat: OBJECT_IDENTIFIER, otherRevInfo: ANY });
const RevocationInfoChoice = CHOICE({ crl: CertificateList, other: CTX(1, IMPLICIT(OtherRevocationInfoFormat)) }, (value: any) => value.otherRevInfoFormat ? 'other' : 'crl');
const CertificateSet = SET_OF(CertificateChoices);
const RevocationInfoChoices = SET_OF(RevocationInfoChoice);
const SignedData = SEQUENCE({ version: CMSVersion, digestAlgorithms: DigestAlgorithmIdentifiers, encapContentInfo: EncapsulatedContentInfo, certificates: OPTIONAL(CTX(0, IMPLICIT(CertificateSet))), crls: OPTIONAL(CTX(1, IMPLICIT(RevocationInfoChoices))), signerInfos: SignerInfos });
const RecipientIdentifier = CHOICE({ issuerAndSerialNumber: IssuerAndSerialNumber, subjectKeyIdentifier: CTX(0, IMPLICIT(SubjectKeyIdentifier_CMS2)) }, (value: any) => isBinary(value) ? 'subjectKeyIdentifier' : 'issuerAndSerialNumber');
const KeyTransRecipientInfo = SEQUENCE({ version: CMSVersion, rid: RecipientIdentifier, keyEncryptionAlgorithm: KeyEncryptionAlgorithmIdentifier, encryptedKey: EncryptedKey });
const OtherKeyAttribute = SEQUENCE({ keyAttrId: OBJECT_IDENTIFIER, keyAttr: OPTIONAL(ANY) });
const RecipientKeyIdentifier = SEQUENCE({ subjectKeyIdentifier: SubjectKeyIdentifier_CMS2, date: OPTIONAL(GeneralizedTime), other: OPTIONAL(OtherKeyAttribute) });
const KeyAgreeRecipientIdentifier = CHOICE({ issuerAndSerialNumber: IssuerAndSerialNumber, rKeyId: CTX(0, IMPLICIT(RecipientKeyIdentifier)) }, (value: any) => isBinary(value) ? 'rKeyId' : 'issuerAndSerialNumber');
const RecipientEncryptedKey = SEQUENCE({ rid: KeyAgreeRecipientIdentifier, encryptedKey: EncryptedKey });
const RecipientEncryptedKeys = SEQUENCE_OF(RecipientEncryptedKey);
const OriginatorPublicKey = SEQUENCE({ algorithm: KeyAlgorithmIdentifier, publicKey: BIT_STRING });
const MQVuserKeyingMaterial = SEQUENCE({ ephemeralPublicKey: OriginatorPublicKey, addedukm: OPTIONAL(CTX(0, EXPLICIT(UserKeyingMaterial))) });
const OriginatorIdentifierOrKey = CHOICE({ issuerAndSerialNumber: IssuerAndSerialNumber, subjectKeyIdentifier: CTX(0, IMPLICIT(SubjectKeyIdentifier_CMS2)), originatorKey: CTX(1, IMPLICIT(OriginatorPublicKey)) }, (value: any) => isBinary(value) ? 'subjectKeyIdentifier' : (value.algorithm ? 'originatorKey' : 'issuerAndSerialNumber'));
const KeyAgreeRecipientInfo = SEQUENCE({ version: CMSVersion, originator: CTX(0, EXPLICIT(OriginatorIdentifierOrKey)), ukm: OPTIONAL(CTX(1, EXPLICIT(UserKeyingMaterial))), keyEncryptionAlgorithm: KeyEncryptionAlgorithmIdentifier, recipientEncryptedKeys: RecipientEncryptedKeys });
const KEKIdentifier = SEQUENCE({ keyIdentifier: OCTET_STRING, date: OPTIONAL(GeneralizedTime), other: OPTIONAL(OtherKeyAttribute) });
const KEKRecipientInfo = SEQUENCE({ version: CMSVersion, kekid: KEKIdentifier, keyEncryptionAlgorithm: KeyEncryptionAlgorithmIdentifier, encryptedKey: EncryptedKey });
const PasswordRecipientInfo = SEQUENCE({ version: CMSVersion, friendlyName: OPTIONAL(CTX(0, IMPLICIT(KeyDerivationAlgorithmIdentifier))), keyEncryptionAlgorithm: KeyEncryptionAlgorithmIdentifier, encryptedKey: EncryptedKey });
const OtherRecipientInfo = SEQUENCE({ oriType: OBJECT_IDENTIFIER, oriValue: ANY });
const RecipientInfo = CHOICE({ ktri: KeyTransRecipientInfo, kari: CTX(1, IMPLICIT(KeyAgreeRecipientInfo)), kekri: CTX(2, IMPLICIT(KEKRecipientInfo)), pwri: CTX(3, IMPLICIT(PasswordRecipientInfo)), ori: CTX(4, IMPLICIT(OtherRecipientInfo)) }, (value: any) => value.rid ? 'ktri' : (value.originator ? 'kari' : (value.kekid ? 'kekri' : (value.oriType ? 'ori' : 'pwri'))));
const OriginatorInfo = SEQUENCE({ certs: OPTIONAL(CTX(0, IMPLICIT(CertificateSet))), crls: OPTIONAL(CTX(1, IMPLICIT(RevocationInfoChoices))) });
const RecipientInfos = SET_OF(RecipientInfo);
const EncryptedContentInfo = SEQUENCE({ contentType: ContentType, contentEncryptionAlgorithm: ContentEncryptionAlgorithmIdentifier, encryptedContent: OPTIONAL(CTX(0, IMPLICIT(EncryptedContent))) });
const EnvelopedData = SEQUENCE({ version: CMSVersion, originatorInfo: OPTIONAL(CTX(0, IMPLICIT(OriginatorInfo))), recipientInfos: RecipientInfos, encryptedContentInfo: EncryptedContentInfo, unprotectedAttrs: OPTIONAL(CTX(1, IMPLICIT(UnprotectedAttributes))) });
const DigestedData = SEQUENCE({ version: CMSVersion, digestAlgorithm: DigestAlgorithmIdentifier, encapContentInfo: EncapsulatedContentInfo, digest: Digest });
const EncryptedData = SEQUENCE({ version: CMSVersion, encryptedContentInfo: EncryptedContentInfo, unprotectedAttrs: OPTIONAL(CTX(1, IMPLICIT(UnprotectedAttributes))) });
const AuthenticatedData = SEQUENCE({ version: CMSVersion, originatorInfo: OPTIONAL(CTX(0, IMPLICIT(OriginatorInfo))), recipientInfos: RecipientInfos, macAlgorithm: MessageAuthenticationCodeAlgorithm, digestAlgorithm: OPTIONAL(CTX(1, DigestAlgorithmIdentifier)), encapContentInfo: EncapsulatedContentInfo, authAttrs: OPTIONAL(CTX(2, IMPLICIT(AuthAttributes))), mac: MessageAuthenticationCode, unauthAttrs: OPTIONAL(CTX(3, IMPLICIT(UnauthAttributes))) });
const AuthEnvelopedData = SEQUENCE({ version: CMSVersion, originatorInfo: OPTIONAL(CTX(0, IMPLICIT(OriginatorInfo))), recipientInfos: RecipientInfos, authEncryptedContentInfo: EncryptedContentInfo, authAttrs: OPTIONAL(CTX(1, IMPLICIT(AuthAttributes))), mac: MessageAuthenticationCode, unauthAttrs: OPTIONAL(CTX(2, IMPLICIT(UnauthAttributes))) });
const EncryptedKeyPackage = CHOICE({ encrypted: EncryptedData, enveloped: CTX(0, IMPLICIT(EnvelopedData)), authEnveloped: CTX(1, IMPLICIT(AuthEnvelopedData)) }, (value: any) => value.encryptedContentInfo ? (value.recipientInfos ? 'enveloped' : 'encrypted') : 'authEnveloped');
const ContentInfo = (ATTRIBUTE({ contentType: ContentType, content: (type: any) => CTX(0, EXPLICIT(type)) }, 'contentType', 'content', undefined, 'CMS') as any)({
    data: OCTET_STRING, signedData: COMBINE(SignedData), envelopedData: COMBINE(EnvelopedData), digestedData: COMBINE(DigestedData), encryptedData: COMBINE(EncryptedData), authData: COMBINE(AuthenticatedData), encryptedKeyPkg: COMBINE(EncryptedKeyPackage), aKeyPackage: COMBINE(AsymmetricKeyPackage)
});
const DigestInfo = SEQUENCE({ digestAlgorithm: DigestAlgorithmIdentifier, digest: Digest });

const PKCS12Attributes = (Attributes as any)({ friendlyName: SET_OF_SINGLE(BMPString), keyProviderNameAttr: SET_OF_SINGLE(BMPString), localKeyId: SET_OF_SINGLE(OCTET_STRING), certKeyIdentifierPropId: SET_OF_SINGLE(OCTET_STRING) });
const SafeBagType = OBJECT_IDENTIFIER;
const CertType = OBJECT_IDENTIFIER;
const CRLType = OBJECT_IDENTIFIER;
const SecretType = OBJECT_IDENTIFIER;
const KeyBag = PrivateKeyInfo;
const PKCS8ShroudedKeyBag = EncryptedPrivateKeyInfo;
const CertBag = (ATTRIBUTE({ certId: CertType, certValue: (type: any) => CTX(0, EXPLICIT(type)) }, 'certId', 'certValue') as any)({ x509Certificate: OCTET_STRING(ENCAPSULATES(Certificate)), sdsiCertificate: IA5String }, OCTET_STRING);
const CRLBag = (ATTRIBUTE({ crlId: CRLType, crlValue: (type: any) => CTX(0, EXPLICIT(type)) }, 'crlId', 'crlValue') as any)({ x509CRL: OCTET_STRING(ENCAPSULATES(CertificateList)) }, OCTET_STRING);
const SecretBag = (ATTRIBUTE({ secretTypeId: SecretType, secretValue: (type: any) => CTX(0, EXPLICIT(type)) }, 'secretTypeId', 'secretValue') as any)({ secret: OCTET_STRING }, OCTET_STRING);
let SafeContents: any;
const SafeBag = (ATTRIBUTE({ bagId: SafeBagType, bagValue: (type: any) => CTX(0, EXPLICIT(type)), bagAttributes: OPTIONAL(PKCS12Attributes) }, 'bagId', 'bagValue') as any)((type: any) => ({ keyBag: KeyBag, pkcs8ShroudedKeyBag: PKCS8ShroudedKeyBag, certBag: CertBag, crlBag: CRLBag, secretBag: SecretBag, safeContentsBag: SafeContents })[type]);
SafeContents = SEQUENCE_OF(SafeBag);
const AuthenticatedSafe = SEQUENCE_OF(ContentInfo);
const MacData = SEQUENCE({ mac: DigestInfo, macSalt: OCTET_STRING, iterations: DEFAULT(INTEGER, 1) });
const PFX = SEQUENCE({ version: INTEGER, authSafe: ContentInfo, macData: OPTIONAL(MacData) }, 'PFX');

const RegToken = UTF8String;
const Authenticator = UTF8String;
const CertId = SEQUENCE({ issuer: GeneralName, serialNumber: INTEGER });
const OldCertId = CertId;
const ProtocolEncrKey = SubjectPublicKeyInfo;
const EncryptedValue = SEQUENCE({ intendedAlg: OPTIONAL(CTX(0, IMPLICIT(AlgorithmIdentifier))), symmAlg: OPTIONAL(CTX(1, IMPLICIT(AlgorithmIdentifier))), encSymmKey: OPTIONAL(CTX(2, IMPLICIT(BIT_STRING))), keyAlg: OPTIONAL(CTX(3, IMPLICIT(AlgorithmIdentifier))), valueHint: OPTIONAL(CTX(4, IMPLICIT(OCTET_STRING))), encValue: BIT_STRING });
const KeyGenParameters = OCTET_STRING;
const EncryptedKey_CRMF = CHOICE({ encryptedValue: EncryptedValue, envelopedData: CTX(0, IMPLICIT(EnvelopedData)) }, (value: any) => value.encryptedContentInfo ? 'envelopedData' : 'encryptedValue');
const PKIArchiveOptions = CHOICE({ encryptedPrivKey: CTX(0, EncryptedKey_CRMF), keyGenParameters: CTX(1, IMPLICIT(KeyGenParameters)), archiveRemGenPrivKey: CTX(2, IMPLICIT(BOOLEAN)) });
const SinglePubInfo = SEQUENCE({ pubMethod: INTEGER({ dontCare: 0, x500: 1, web: 2, ldap: 3 }), pubLocation: OPTIONAL(GeneralName) });
const PKIPublicationInfo = SEQUENCE({ action: INTEGER({ dontPublish: 0, pleasePublish: 1 }), pubInfos: OPTIONAL(SEQUENCE_OF(SinglePubInfo)) });
const SubsequentMessage = INTEGER({ encrCert: 0, challengeResp: 1 });
const PKMACValue = SEQUENCE({ algId: AlgorithmIdentifier, value: BIT_STRING });
const POPOPrivKey = CHOICE({ thisMessage: CTX(0, IMPLICIT(BIT_STRING)), subsequentMessage: CTX(1, IMPLICIT(SubsequentMessage)), dhMAC: CTX(2, IMPLICIT(BIT_STRING)), agreeMAC: CTX(3, IMPLICIT(PKMACValue)), encryptedKey: CTX(4, IMPLICIT(EnvelopedData)) });
const POPOSigningKeyInput = SEQUENCE({ authInfo: CHOICE({ sender: CTX(0, EXPLICIT(GeneralName)), publicKeyMAC: PKMACValue }), publicKey: SubjectPublicKeyInfo });
const POPOSigningKey = SEQUENCE({ poposkInput: OPTIONAL(CTX(0, POPOSigningKeyInput)), algorithmIdentifier: AlgorithmIdentifier, signature: BIT_STRING });
const ProofOfPossession = CHOICE({ raVerified: CTX(0, IMPLICIT(NULL)), signature: CTX(1, IMPLICIT(POPOSigningKey)), keyEncipherment: CTX(2, IMPLICIT(POPOPrivKey)), keyAgreement: CTX(3, IMPLICIT(POPOPrivKey)) });
const Controls = SEQUENCE_OF(AttributeTypeAndValue({ regToken: RegToken, authenticator: Authenticator, pkiPublicationInfo: PKIPublicationInfo, pkiArchiveOptions: PKIArchiveOptions, oldCertID: OldCertId, protocolEncrKey: ProtocolEncrKey }));
const OptionalValidity = SEQUENCE({ notBefore: OPTIONAL(CTX(0, IMPLICIT(Time))), notAfter: OPTIONAL(CTX(1, IMPLICIT(Time))) });
const CertTemplate = SEQUENCE({ version: OPTIONAL(CTX(0, IMPLICIT(Version))), serialNumber: OPTIONAL(CTX(1, IMPLICIT(INTEGER))), signingAlg: OPTIONAL(CTX(2, IMPLICIT(AlgorithmIdentifier))), issuer: OPTIONAL(CTX(3, IMPLICIT(Name))), validity: OPTIONAL(CTX(4, IMPLICIT(OptionalValidity))), subject: OPTIONAL(CTX(5, IMPLICIT(Name))), publicKey: OPTIONAL(CTX(6, IMPLICIT(SubjectPublicKeyInfo))), issuerUID: OPTIONAL(CTX(7, IMPLICIT(UniqueIdentifier))), subjectUID: OPTIONAL(CTX(8, IMPLICIT(UniqueIdentifier))), extensions: OPTIONAL(CTX(9, IMPLICIT(Extensions))) });
const CertRequest = SEQUENCE({ certReqId: INTEGER, certTemplate: CertTemplate, controls: OPTIONAL(Controls) });
const UTF8Pairs = UTF8String;
const CertReq = CertRequest;
const EncKeyWithID = SEQUENCE({ privateKey: PrivateKeyInfo, identifier: OPTIONAL(CHOICE({ string: UTF8String, generalName: GeneralName }, (value: any) => typeof value === 'string' || value instanceof String ? 'string' : 'generalName')) });
const CertReqMsg = SEQUENCE({ certReq: CertRequest, popo: OPTIONAL(ProofOfPossession), regInfo: OPTIONAL(SEQUENCE_OF(AttributeTypeAndValue({ utf8Pairs: UTF8Pairs, certReq: CertReq, encKeyWithID: EncKeyWithID }))) });
const CertReqMessages = SEQUENCE_OF(CertReqMsg);

const PendInfo = SEQUENCE({ pendToken: OCTET_STRING, pendTime: GeneralizedTime });
const CMCStatus = INTEGER({ success: 0, failed: 2, pending: 3, noSupport: 4, confirmRequired: 5, popRequired: 6, partial: 7 });
const CMCFailInfo = INTEGER({ badAlg: 0, badMessageCheck: 1, badRequest: 2, badTime: 3, badCertId: 4, unsupportedExt: 5, mustArchiveKeys: 6, badIdentity: 7, popRequired: 8, popFailed: 9, noKeyReuse: 10, internalCAError: 11, tryLater: 12, authDataFail: 13 });
const CMCStatusInfo = SEQUENCE({ cMCStatus: CMCStatus, bodyList: SEQUENCE_OF(BodyPartID), statusString: OPTIONAL(UTF8String), otherInfo: OPTIONAL(CHOICE({ failInfo: CMCFailInfo, pendInfo: PendInfo })) });
const AddExtensions = SEQUENCE({ pkiDataReference: BodyPartID, certReferences: SEQUENCE_OF(BodyPartID), extensions: SEQUENCE_OF(ExtensionFactory) });
const LraPopWitness = SEQUENCE({ pkiDataBodyid: BodyPartID, bodyIds: SEQUENCE_OF(BodyPartID) });
const GetCert = SEQUENCE({ issuerName: GeneralName, serialNumber: INTEGER });
const GetCRL = SEQUENCE({ issuerName: Name, cRLName: OPTIONAL(GeneralName), time: OPTIONAL(GeneralizedTime), reasons: OPTIONAL(ReasonFlags) });
const RevokeRequest = SEQUENCE({ issuerName: Name, serialNumber: INTEGER, reason: CRLReason, invalidityDate: OPTIONAL(GeneralizedTime), passphrase: OPTIONAL(OCTET_STRING), comment: OPTIONAL(UTF8String) });
const DecryptedPOP = SEQUENCE({ bodyPartID: BodyPartID, thePOPAlgID: AlgorithmIdentifier, thePOP: OCTET_STRING });
const CMCCertId = IssuerAndSerialNumber;
const BodyPartReference = CHOICE({ bodyPartID: BodyPartID, bodyPartPath: BodyPartPath });
const CMCStatusInfoV2 = SEQUENCE({ cMCStatus: CMCStatus, bodyList: SEQUENCE_OF(BodyPartReference), statusString: OPTIONAL(UTF8String), otherInfo: OPTIONAL(CHOICE({ failInfo: CMCFailInfo, pendInfo: PendInfo, extendedFailInfo: SEQUENCE({ failInfoOID: OBJECT_IDENTIFIER, failInfoValue: AttributeValue }) })) });
const PublishTrustAnchors = SEQUENCE({ seqNumber: INTEGER, hashAlgorithm: AlgorithmIdentifier, anchorHashes: SEQUENCE_OF(OCTET_STRING) });
const AuthPublish = BodyPartID;
const BodyPartList = SEQUENCE_OF(BodyPartID);
const CMCPublicationInfo = SEQUENCE({ hashAlg: AlgorithmIdentifier, certHashes: SEQUENCE_OF(OCTET_STRING), pubInfo: PKIPublicationInfo });
const ModCertTemplate = SEQUENCE({ pkiDataReference: BodyPartPath, certReferences: BodyPartList, replace: DEFAULT(BOOLEAN, true), certTemplate: CertTemplate });
const ControlsProcessed = SEQUENCE({ bodyList: SEQUENCE_OF(BodyPartReference) });
const IdentifyProofV2 = SEQUENCE({ proofAlgID: AlgorithmIdentifier, macAlgId: AlgorithmIdentifier, witness: OCTET_STRING });
const PopLinkWitnessV2 = SEQUENCE({ keyGenAlgorithm: AlgorithmIdentifier, macAlgorithm: AlgorithmIdentifier, witness: OCTET_STRING });
const TaggedCertificationRequest = SEQUENCE({ bodyPartID: BodyPartID, certificationRequest: CertificationRequest });
const TaggedContentInfo = SEQUENCE({ bodyPartID: BodyPartID, contentInfo: ContentInfo });
const OtherMsg = SEQUENCE({ bodyPartID: BodyPartID, otherMsgType: OBJECT_IDENTIFIER, otherMsgValue: ANY });
const TaggedRequest = CHOICE({ tcr: CTX(0, IMPLICIT(TaggedCertificationRequest)), crm: CTX(1, IMPLICIT(CertReqMsg)), orm: CTX(2, IMPLICIT(SEQUENCE({ bodyPartID: BodyPartID, requestMessageType: OBJECT_IDENTIFIER, requestMessageValue: ANY }))) });
const EncryptedPOP = SEQUENCE({ request: TaggedRequest, cms: ContentInfo, thePOPAlgID: AlgorithmIdentifier, witnessAlgID: AlgorithmIdentifier, witness: OCTET_STRING });
const TaggedAttribute = (ATTRIBUTE({ bodyPartID: BodyPartID, attrType: OBJECT_IDENTIFIER, attrValues: (type: any) => SET_OF(type) }, 'attrType', 'attrValues', AttributeValue) as any)({
    statusInfo: CMCStatusInfo, identification: UTF8String, identityProof: OCTET_STRING, dataReturn: OCTET_STRING, transactionId: INTEGER, senderNonce: OCTET_STRING, recipientNonce: OCTET_STRING, addExtensions: AddExtensions, encryptedPOP: EncryptedPOP, decryptedPOP: DecryptedPOP, lraPOPWitness: LraPopWitness, getCert: GetCert, getCRL: GetCRL, revokeRequest: RevokeRequest, regInfo: OCTET_STRING, responseInfo: OCTET_STRING, queryPending: OCTET_STRING, popLinkRandom: OCTET_STRING, popLinkWitness: OCTET_STRING, confirmCertAcceptance: CMCCertId, statusInfoV2: CMCStatusInfoV2, trustedAnchors: PublishTrustAnchors, authPublish: AuthPublish, batchRequests: BodyPartList, batchResponses: BodyPartList, publishCert: CMCPublicationInfo, modCertTemplate: ModCertTemplate, controlProcessed: ControlsProcessed, popLinkWitnessV2: PopLinkWitnessV2, identityProofV2: IdentifyProofV2
});
const PKIData = SEQUENCE({ controlSequence: SEQUENCE_OF(TaggedAttribute), reqSequence: SEQUENCE_OF(TaggedRequest), cmsSequence: SEQUENCE_OF(TaggedContentInfo), otherMsgSequence: SEQUENCE_OF(OtherMsg) }, 'PKI REQUEST');
const PKIResponse = SEQUENCE({ controlSequence: SEQUENCE_OF(TaggedAttribute), cmsSequence: SEQUENCE_OF(TaggedContentInfo), otherMsgSequence: SEQUENCE_OF(OtherMsg) }, 'PKI RESPONSE');

export class GostASN1 {
    GostPrivateKeyInfo = GostPrivateKeyInfo;
    GostSubjectPublicKeyInfo = GostSubjectPublicKeyInfo;
    GostKeyContainer = GostKeyContainer;
    GostKeyContainerName = GostKeyContainerName;
    GostPrivateKeys = GostPrivateKeys;
    GostPrivateMasks = GostPrivateMasks;
    ViPNetInfo = ViPNetInfo;
    GostSignature = GostSignature;
    GostEncryptedKey = GostEncryptedKey;
    GostWrappedPrivateKey = GostWrappedPrivateKey;
    PrivateKeyInfo = PrivateKeyInfo;
    EncryptedPrivateKeyInfo = EncryptedPrivateKeyInfo;
    SubjectPublicKeyInfo = SubjectPublicKeyInfo;
    TBSCertificate = TBSCertificate;
    Certificate = Certificate;
    CertificationRequestInfo = CertificationRequestInfo;
    CertificationRequest = CertificationRequest;
    TBSCertList = TBSCertList;
    CertificateList = CertificateList;
    AttributeCertificateInfo = AttributeCertificateInfo;
    AttributeCertificate = AttributeCertificate;
    SignedAttributes = SignedAttributes;
    UnsignedAttributes = UnsignedAttributes;
    ContentInfo = ContentInfo;
    SafeContents = SafeContents;
    AuthenticatedSafe = AuthenticatedSafe;
    PFX = PFX;
    PKIData = PKIData;
    PKIResponse = PKIResponse;
}
