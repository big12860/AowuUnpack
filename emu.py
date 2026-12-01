#!/usr/bin/env python3
"""
嗷呜壳脱壳器 v2：Unicorn 模拟 aarch64 so，跑 JNI_OnLoad，
捕获 RegisterNatives 注册表，再模拟 getLoader 拿解密 dex。

跑在 CI（x86_64）上，纯软件模拟跨架构。
"""
import struct, sys, os, json

from unicorn import *
from unicorn.arm64_const import *
from capstone import *

SO_PATH   = 'awdm-v8.so'
AMNS_PATH = 'aowunnn.amns'
OUT_DEX   = 'dumped.dex'
OUT_LOG   = 'emu_log.json'

# 内存布局
BASE_SO     = 0x10000000
BASE_STACK  = 0x20000000
STACK_SIZE  = 0x200000
BASE_HEAP   = 0x30000000
BASE_JNI    = 0x40000000   # JNIEnv 函数表
BASE_VM     = 0x41000000   # JavaVM 函数表
BASE_STR    = 0x50000000   # 字符串
BASE_LIBC   = 0x60000000   # libc 导入 stub 页
RET_SENTINEL = 0x70000000   # 独立的可执行返回哨兵

# JNINativeInterface 索引（标准 JNI 规范）
JNI_IDX = {
    'GetVersion': 4, 'DefineClass': 5, 'FindClass': 6,
    'GetSuperclass': 10, 'IsAssignableFrom': 11, 'Throw': 13, 'ThrowNew': 14,
    'ExceptionOccurred': 15, 'ExceptionDescribe': 16, 'ExceptionClear': 17,
    'PushLocalFrame': 19, 'PopLocalFrame': 20,
    'NewGlobalRef': 21, 'DeleteGlobalRef': 22, 'DeleteLocalRef': 23,
    'IsSameObject': 24, 'NewLocalRef': 25, 'EnsureLocalCapacity': 26,
    'AllocObject': 27, 'NewObject': 28, 'GetObjectClass': 31, 'IsInstanceOf': 32,
    'GetMethodID': 33, 'CallObjectMethod': 34, 'CallBooleanMethod': 37,
    'CallIntMethod': 49, 'CallVoidMethod': 61,
    'GetFieldID': 94, 'GetObjectField': 95, 'GetBooleanField': 100,
    'GetIntField': 104, 'GetStaticMethodID': 113,
    'GetStaticObjectField': 145, 'GetStaticIntField': 150,
    'NewString': 163, 'GetStringLength': 164, 'GetStringChars': 165,
    'ReleaseStringChars': 166, 'NewStringUTF': 167, 'GetStringUTFLength': 168,
    'GetStringUTFChars': 169, 'ReleaseStringUTFChars': 170,
    'GetArrayLength': 171, 'NewObjectArray': 172, 'GetObjectArrayElement': 173,
    'SetObjectArrayElement': 174, 'NewBooleanArray': 175,
    'NewByteArray': 176, 'NewCharArray': 177, 'NewShortArray': 178,
    'NewIntArray': 179, 'NewLongArray': 180, 'NewFloatArray': 181,
    'NewDoubleArray': 182,
    'GetBooleanArrayElements': 183, 'GetByteArrayElements': 184,
    'GetCharArrayElements': 185, 'GetShortArrayElements': 186,
    'GetIntArrayElements': 187,
    'ReleaseBooleanArrayElements': 191, 'ReleaseByteArrayElements': 192,
    'ReleaseCharArrayElements': 193,
    'GetBooleanArrayRegion': 199, 'GetByteArrayRegion': 200,
    'SetBooleanArrayRegion': 207, 'SetByteArrayRegion': 208,
    'RegisterNatives': 215, 'UnregisterNatives': 216,
    'MonitorEnter': 217, 'MonitorExit': 218,
    'GetJavaVM': 219, 'GetStringRegion': 220, 'GetStringUTFRegion': 221,
    'GetPrimitiveArrayCritical': 222, 'ReleasePrimitiveArrayCritical': 223,
    'GetStringCritical': 224, 'ReleaseStringCritical': 225,
    'NewWeakGlobalRef': 226, 'DeleteWeakGlobalRef': 227,
    'ExceptionCheck': 228,
}
IDX2NAME = {v:k for k,v in JNI_IDX.items()}

# JavaVM (JNIInvokeInterface) 索引
VM_IDX = {'DestroyJavaVM':3, 'AttachCurrentThread':4, 'DetachCurrentThread':5,
          'GetEnv':6, 'AttachCurrentThreadAsDaemon':7}

class Obj:
    """伪 Java 对象"""
    _next = 0x1000
    def __init__(self, kind, **kw):
        Obj._next += 0x10
        self.addr = BASE_HEAP + Obj._next
        self.kind = kind
        self.name = kw.get('name', kind)
        if 'data' not in kw:
            self.data = bytearray()
        self.__dict__.update(kw)
        if not isinstance(self.data, (bytearray, bytes)):
            self.data = bytearray(self.data)
    def __repr__(self): return '<%s @0x%x>' % (self.kind, self.addr)

class Emu:
    def __init__(self, so):
        self.so = so
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.objs = {}            # addr -> Obj
        self.jni_log = []         # JNI 调用记录
        self.reg_natives = []     # RegisterNatives 捕获
        self.next_obj = 0
        self.str_map = {}         # addr -> str
        self.next_str = 0
        self.heap_off = 0
        self.unresolved = []
        self.imports = {}
        self.libc_calls = []
        self.libc_err = []
        self.fd_files = {}
        self.open_log = []

    # ---------- 内存 ----------
    def setup(self):
        u = self.uc
        sz = (len(self.so) + 0xFFF) & ~0xFFF
        u.mem_map(BASE_SO, sz + 0x20000)
        u.mem_write(BASE_SO, self.so)
        u.mem_map(BASE_STACK, STACK_SIZE)
        u.mem_map(BASE_HEAP, 0x200000)
        u.mem_map(BASE_JNI, 0x10000)
        u.mem_map(BASE_VM, 0x10000)
        u.mem_map(BASE_STR, 0x200000)
        u.mem_map(0xDEAD0000, 0x10000)    # JNI 函数桩页
        u.mem_map(0xBEEF0000, 0x10000)    # JavaVM 函数桩页
        u.mem_write(0xDEAD0000, b'\xc0\x03\x5f\xd6' * 0x4000)
        u.mem_write(0xBEEF0000, b'\xc0\x03\x5f\xd6' * 0x4000)
        u.mem_map(RET_SENTINEL, 0x1000)   # 返回哨兵页
        u.mem_write(RET_SENTINEL, b'\xc0\x03\x5f\xd6')  # ret
        u.reg_write(UC_ARM64_REG_SP, BASE_STACK + STACK_SIZE - 0x1000)

    def alloc(self, n):
        a = BASE_HEAP + self.heap_off
        self.heap_off += (n + 0xF) & ~0xF
        if self.heap_off > 0x1F0000:
            raise RuntimeError('heap 溢出')
        return a

    def new_obj(self, kind, **kw):
        o = Obj(kind, **kw)
        self.objs[o.addr] = o
        return o

    def put_str(self, s):
        b = s.encode('utf-8') + b'\0'
        a = BASE_STR + self.next_str
        self.uc.mem_write(a, b)
        self.str_map[a] = s
        self.next_str += (len(b)+0xF) & ~0xF
        return a

    def read_bytes(self, addr, maxlen=256):
        try:
            b = bytes(self.uc.mem_read(addr, maxlen))
            e = b.find(b'\0')
            return b[:e if e >= 0 else maxlen]
        except Exception:
            return b''

    def read_cstr(self, addr, maxlen=512):
        if addr in self.str_map: return self.str_map[addr]
        try:
            b = self.uc.mem_read(addr, maxlen)
            e = b.find(b'\0')
            return bytes(b[:e if e>=0 else maxlen]).decode('utf-8','replace')
        except: return ''

    # ---------- JNI 表 ----------
    def build_jni_tables(self):
        u = self.uc
        # JNIEnv: 指针 -> 函数表
        jni_tbl = BASE_JNI
        for idx in IDX2NAME:
            u.mem_write(jni_tbl + idx*8, struct.pack('<Q', 0xDEAD0000 + idx*8))
        self.env_ptr = BASE_JNI + 0x8000
        u.mem_write(self.env_ptr, struct.pack('<Q', jni_tbl))

        # JavaVM
        vm_tbl = BASE_VM
        for idx in VM_IDX.values():
            u.mem_write(vm_tbl + idx*8, struct.pack('<Q', 0xBEEF0000 + idx*8))
        self.vm_ptr = BASE_VM + 0x8000
        u.mem_write(self.vm_ptr, struct.pack('<Q', vm_tbl))


    def relocate(self):
        """ELF64 重定位：RELATIVE 加基址；GLOB_DAT/JUMP_SLOT 按符号名绑到 libc stub"""
        d = self.so
        u = self.uc
        e_shoff = struct.unpack('<Q', d[0x28:0x30])[0]
        e_shentsize = struct.unpack('<H', d[0x3A:0x3C])[0]
        e_shnum = struct.unpack('<H', d[0x3C:0x3E])[0]
        e_shstrndx = struct.unpack('<H', d[0x3E:0x40])[0]
        secs = []
        for i in range(e_shnum):
            o = e_shoff + i*e_shentsize
            name,typ,flags,addr,off,size,link,info,align,entsize = struct.unpack('<IIQQQQIIQQ', d[o:o+64])
            secs.append(dict(name=name,typ=typ,addr=addr,off=off,size=size,link=link,entsize=entsize))
        shstr = secs[e_shstrndx]
        def sname(n):
            x = d[shstr['off']+n:]
            return x[:x.index(b'\0')].decode('latin-1')

        dynsym = dynstr = None
        for sec in secs:
            n = sname(sec['name'])
            if n == '.dynsym': dynsym = sec
            elif n == '.dynstr': dynstr = sec
        def symname(idx):
            o = dynsym['off'] + idx*24
            nameoff = struct.unpack('<I', d[o:o+4])[0]
            x = d[dynstr['off']+nameoff:]
            return x[:x.index(b'\0')].decode('latin-1')

        # libc stub 页：每符号 16 字节，写入 ret
        u.mem_map(BASE_LIBC, 0x10000)
        u.mem_write(BASE_LIBC, b'\xc0\x03\x5f\xd6' * 0x4000)

        rel_cnt = 0
        imported = {}
        for sec in secs:
            nm = sname(sec['name'])
            if nm not in ('.rela.dyn', '.rela.plt'):
                continue
            for i in range(sec['size'] // 24):
                o = sec['off'] + i*24
                r_offset, r_info, r_addend = struct.unpack('<QQq', d[o:o+24])
                r_type = r_info & 0xFFFFFFFF
                r_sym  = r_info >> 32
                target = BASE_SO + r_offset
                if r_type == 1027:                      # R_AARCH64_RELATIVE
                    u.mem_write(target, struct.pack('<Q', BASE_SO + r_addend))
                elif r_type in (1026, 257, 1025):       # GLOB_DAT / ABS64 / JUMP_SLOT
                    if r_sym == 0:
                        u.mem_write(target, struct.pack('<Q', 0))
                    else:
                        sname_ = symname(r_sym)
                        if sname_ not in imported:
                            imported[sname_] = BASE_LIBC + len(imported)*16
                        u.mem_write(target, struct.pack('<Q', imported[sname_]))
                rel_cnt += 1
        self.imports = imported
        print('  重定位 %d 条, 导入 %d: %s' % (rel_cnt, len(imported), ','.join(sorted(imported))))

    def dispatch_libc(self, uc, addr):
        """模拟 libc 导入"""
        name = None
        for k, v in self.imports.items():
            if v == addr:
                name = k
                break
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        self.libc_calls.append(name)
        ret = 0
        try:
            if name == 'malloc':
                ret = self.alloc(max(int(x0), 16))
            elif name == 'free':
                ret = 0
            elif name == 'memcpy':
                data = bytes(uc.mem_read(x1, int(x2))) if x2 else b''
                if data: uc.mem_write(x0, data)
                ret = x0
            elif name == 'strncpy':
                data = b''
                n = int(x2)
                p = int(x1)
                while len(data) < n:
                    c = bytes(uc.mem_read(p+len(data), 1))
                    if c == b'\0':
                        data += b'\0' * (n - len(data))
                        break
                    data += c
                if data: uc.mem_write(x0, data)
                ret = x0
            elif name == 'strlen':
                n = 0
                while bytes(uc.mem_read(int(x0)+n, 1)) != b'\0':
                    n += 1
                ret = n
            elif name == 'strcmp':
                a = self.read_cstr(int(x0)); b = self.read_cstr(int(x1))
                ret = 0 if a == b else (1 if a > b else (-1 & 0xFFFFFFFFFFFFFFFF))
            elif name == 'snprintf':
                fmt = self.read_cstr(int(x1))
                try:
                    out = fmt.replace('%d', str(int(x2))).replace('%s', self.read_cstr(int(x2)))
                except Exception:
                    out = fmt
                b = out.encode() + b'\0'
                uc.mem_write(x0, b)
                ret = len(b) - 1
            elif name == 'open':
                path = self.read_cstr(int(x0))
                self.fd_files[3] = {'path': path, 'data': bytearray()}
                self.open_log.append(path)
                ret = 3
            elif name == 'write':
                fd = int(x0)
                if fd in self.fd_files and x2:
                    self.fd_files[fd]['data'] += bytes(uc.mem_read(x1, int(x2)))
                ret = x2
            elif name == 'close':
                fd = int(x0)
                if fd in self.fd_files:
                    f = self.fd_files.pop(fd)
                    n = len(f['data'])
                    if n > 0:
                        base = f['path'].rsplit('/',1)[-1] or 'out.bin'
                        base = ''.join(c if c.isalnum() or c in '._-' else '_' for c in base)
                        fn = 'libc_out_%s' % base
                        open(fn,'wb').write(bytes(f['data']))
                        print('      [写文件] %s <- %d 字节' % (fn, n))
                ret = 0
            elif name in ('chmod', 'fsync', 'setenv', '__cxa_finalize', 'syscall'):
                ret = 0
        except Exception as e:
            self.libc_err.append('%s:%s' % (name, e))
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))


    def make_inputstream(self, data):
        o = self.new_obj('inputstream', data=bytes(data))
        o.pos = 0
        return o

    def scan_dex(self, tag=''):
        """全内存扫描 dex 魔数，命中就 dump"""
        u = self.uc
        found = []
        for base, size in ((BASE_SO, 0x40000), (BASE_HEAP, 0x200000),
                           (BASE_STR, 0x200000), (BASE_STACK, STACK_SIZE)):
            try:
                buf = bytes(u.mem_read(base, size))
            except Exception:
                continue
            i = 0
            while True:
                i = buf.find(b'dex\n', i)
                if i < 0: break
                found.append(base + i)
                i += 4
        if found:
            print('    [dex 命中%s] %s' % (tag, ['0x%x'%a for a in found[:8]]))
            for n, a in enumerate(found[:4]):
                try:
                    head = bytes(u.mem_read(a, 0x70))
                    import struct as _s
                    fsize = _s.unpack('<I', head[0x20:0x24])[0]
                    hsize = _s.unpack('<I', head[0x24:0x28])[0]
                    print('      0x%x file_size=%d header=%d' % (a, fsize, hsize))
                    if 0x70 <= fsize <= 0x4000000:
                        blob = bytes(u.mem_read(a, fsize))
                        open('dumped_%d.dex' % n, 'wb').write(blob)
                        print('      已保存 dumped_%d.dex (%d 字节)' % (n, len(blob)))
                except Exception as e:
                    print('      读取失败', e)
        return found

    def init_bss_flags(self):
        """把可疑的初始化标志置 1，试探 VM 解释器"""
        u = self.uc
        for off in (0x34e84, 0x34e80, 0x34e88):
            try:
                u.mem_write(BASE_SO + off, struct.pack('<I', 1))
            except Exception:
                pass

    def hook(self):
        u = self.uc
        self.last_pc = 0
        self.pc_trace = []
        def on_code(uc, addr, size, _):
            self.last_pc = addr
            if len(self.pc_trace) < 200:
                self.pc_trace.append(addr)
            if 0xDEAD0000 <= addr < 0xDEAE0000:
                self.dispatch_jni(uc, (addr - 0xDEAD0000) // 8)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            elif 0xBEEF0000 <= addr < 0xBEF00000:
                self.dispatch_vm(uc, (addr - 0xBEEF0000) // 8)
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            elif BASE_LIBC <= addr < BASE_LIBC + 0x10000:
                self.dispatch_libc(uc, addr)
        u.hook_add(UC_HOOK_CODE, on_code)

    # ---------- JNI 分发 ----------
    def dispatch_jni(self, uc, idx):
        name = IDX2NAME.get(idx, 'jni_%d' % idx)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)

        if name == 'RegisterNatives':
            clazz, methods, n = x1, x2, x3
            cname = self.objs.get(clazz).name if clazz in self.objs else '?'
            self.jni_log.append({'jni':'RegisterNatives','class':cname,'n':n})
            for i in range(n):
                try:
                    ent = uc.mem_read(methods + i*24, 24)
                    nm, sig, fn = struct.unpack('<QQQ', ent)
                    mraw = self.read_bytes(nm)
                    sraw = self.read_bytes(sig, 512)
                    self.reg_natives.append({'class':cname,
                                             'method':mraw.hex(), 'sig':sraw.hex(),
                                             'name_ptr':nm, 'sig_ptr':sig, 'addr':fn})
                except Exception as e:
                    pass
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name == 'FindClass':
            cname = self.read_cstr(x1)
            o = self.new_obj('class', name=cname)
            self.jni_log.append({'jni':'FindClass','name':cname,'ret':o.addr})
            uc.reg_write(UC_ARM64_REG_X0, o.addr)
            return

        if name == 'GetObjectClass':
            o = self.objs.get(x1)
            c = self.new_obj('class', name=(o.kind if o else '?'))
            uc.reg_write(UC_ARM64_REG_X0, c.addr)
            return

        if name in ('GetMethodID','GetStaticMethodID'):
            cname = self.objs.get(x1).name if x1 in self.objs else '?'
            mname = self.read_cstr(x2)
            msig  = self.read_cstr(x3)
            m = self.new_obj('method', cname=cname, mname=mname, sig=msig)
            self.jni_log.append({'jni':name,'class':cname,
                                 'method':mname.encode('utf-8','replace').hex(),
                                 'sig':msig.encode('utf-8','replace').hex(),
                                 'ret':'0x%x'%m.addr})
            uc.reg_write(UC_ARM64_REG_X0, m.addr)
            return

        if name == 'NewStringUTF':
            s = self.read_cstr(x1)
            o = self.new_obj('string', text=s)
            uc.reg_write(UC_ARM64_REG_X0, o.addr)
            return

        if name == 'GetStringUTFChars':
            o = self.objs.get(x1)
            s = o.text if o and hasattr(o,'text') else ''
            a = self.put_str(s)
            uc.reg_write(UC_ARM64_REG_X0, a)
            return

        if name == 'GetStringLength':
            o = self.objs.get(x1)
            uc.reg_write(UC_ARM64_REG_X0, len(o.text) if o and hasattr(o,'text') else 0)
            return

        if name == 'NewByteArray':
            o = self.new_obj('bytearray', size=x1, data=bytearray(x1))
            uc.reg_write(UC_ARM64_REG_X0, o.addr)
            return

        if name == 'GetArrayLength':
            o = self.objs.get(x1)
            n = getattr(o,'size',0) if o else 0
            uc.reg_write(UC_ARM64_REG_X0, n)
            return

        if name == 'GetByteArrayElements':
            o = self.objs.get(x1)
            if o and hasattr(o,'data'):
                a = self.alloc(len(o.data)+16)
                uc.mem_write(a, bytes(o.data))
                uc.reg_write(UC_ARM64_REG_X0, a)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name == 'SetByteArrayRegion':
            arr, start, ln, buf = x1, x2, x3, uc.reg_read(UC_ARM64_REG_X4)
            o = self.objs.get(arr)
            if o is not None and hasattr(o,'data'):
                try:
                    d = bytes(uc.mem_read(buf, ln))
                    o.data[start:start+ln] = d
                    o.captured = getattr(o,'captured',bytearray()) + d
                except: pass
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name == 'GetByteArrayRegion':
            arr, start, ln, buf = x1, x2, x3, uc.reg_read(UC_ARM64_REG_X4)
            o = self.objs.get(arr)
            if o is not None and hasattr(o,'data'):
                try: uc.mem_write(buf, bytes(o.data[start:start+ln]))
                except: pass
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name == 'GetJavaVM':
            uc.mem_write(x1, struct.pack('<Q', self.vm_ptr))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name == 'GetVersion':
            uc.reg_write(UC_ARM64_REG_X0, 0x00010006)
            return

        if name in ('ExceptionCheck','ExceptionOccurred'):
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return

        if name in ('NewGlobalRef','NewLocalRef'):
            uc.reg_write(UC_ARM64_REG_X0, x1)
            return

        if name == 'NewObject':
            o = self.new_obj('object')
            uc.reg_write(UC_ARM64_REG_X0, o.addr)
            return

        if name.startswith('Call'):
            # InputStream.read(byte[],int,int) / read(byte[]) 走这里
            target = self.objs.get(x0)
            mid    = self.objs.get(x1)
            mname  = getattr(mid, 'mname', '')
            if target is not None and getattr(target, 'kind', '') == 'inputstream':
                pos = getattr(target, 'pos', 0)
                data = getattr(target, 'data', b'')
                if mname == 'read':
                    # read(byte[] b) 或 read(byte[],int,int)
                    if x3:
                        buf, off, ln = x2, x3, uc.reg_read(UC_ARM64_REG_X4)
                    elif x2:
                        buf, off, ln = x2, 0, len(data) - pos
                    else:
                        # read() 单字节
                        if pos < len(data):
                            target.pos = pos + 1
                            uc.reg_write(UC_ARM64_REG_X0, data[pos])
                        else:
                            uc.reg_write(UC_ARM64_REG_X0, -1 & 0xFFFFFFFFFFFFFFFF)
                        return
                    chunk = data[pos:pos+ln]
                    if chunk:
                        uc.mem_write(buf+off, chunk)
                    target.pos = pos + len(chunk)
                    uc.reg_write(UC_ARM64_REG_X0, len(chunk))
                    return
                if mname == 'close':
                    uc.reg_write(UC_ARM64_REG_X0, 0)
                    return
            if name == 'CallIntMethod':
                uc.reg_write(UC_ARM64_REG_X0, 0)
                return
            o = self.new_obj('object')
            uc.reg_write(UC_ARM64_REG_X0, o.addr)
            return

        # 默认返回 0
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def dispatch_vm(self, uc, idx):
        name = [k for k,v in VM_IDX.items() if v==idx]
        name = name[0] if name else 'vm_%d' % idx
        self.jni_log.append({'jni':'VM.'+name})
        if name == 'GetEnv':
            # GetEnv(JavaVM*, void** env, jint version)
            envp = uc.reg_read(UC_ARM64_REG_X1)
            uc.mem_write(envp, struct.pack('<Q', self.env_ptr))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            return
        uc.reg_write(UC_ARM64_REG_X0, 0)

    # ---------- 执行 ----------
    def call(self, addr, args, timeout=30):
        u = self.uc
        for i,a in enumerate(args):
            u.reg_write(UC_ARM64_REG_X0 + i, a & 0xFFFFFFFFFFFFFFFF)
        u.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
        try:
            u.emu_start(addr, RET_SENTINEL, timeout=timeout*1000000, count=20000000)
        except UcError as e:
            print('    [崩溃] PC=0x%x  LR=0x%x  SP=0x%x' % (
                u.reg_read(UC_ARM64_REG_PC), u.reg_read(UC_ARM64_REG_LR), u.reg_read(UC_ARM64_REG_SP)))
            print('    [崩溃] 最后执行 0x%x' % getattr(self,'last_pc',0))
            if getattr(self,'pc_trace',None):
                print('    [崩溃] 轨迹尾部:', ['0x%x'%a for a in self.pc_trace[-10:]])
            return ('ERR', str(e), u.reg_read(UC_ARM64_REG_X0))
        return ('OK', None, u.reg_read(UC_ARM64_REG_X0))

def main():
    so = open(SO_PATH,'rb').read()
    print('so:', len(so))
    emu = Emu(so)
    emu.setup()
    emu.relocate()
    emu.build_jni_tables()
    emu.init_bss_flags()
    emu.hook()
    print('内存布局 + JNI 表就绪')

    # 1) JNI_OnLoad
    print()
    print('=== 1) JNI_OnLoad ===')
    st, err, ret = emu.call(BASE_SO + 0xfce4, [emu.vm_ptr, 0], timeout=60)
    print('  状态:', st, err or '')
    print('  返回:', hex(ret))
    print('  JNI 调用数:', len(emu.jni_log))
    print('  libc 调用:', len(emu.libc_calls), emu.libc_calls[:20])
    if emu.libc_err: print('  libc 错误:', emu.libc_err[:5])
    if emu.open_log: print('  open 路径:', emu.open_log[:10])
    print()
    print('=== RegisterNatives 注册表 ===')
    for r in emu.reg_natives:
        print('  addr=0x%-10x' % r['addr'])
        print('    name(%3d) %s' % (len(r['method'])//2, r['method']))
        print('    sig (%3d) %s' % (len(r['sig'])//2, r['sig']))
    print()
    print('=== JNI 调用序列（前 40）===')
    for j in emu.jni_log[:40]:
        print(' ', j)

    # 2) 依次调用 4 个注册的 native，找返回 dex 的
    print()
    print('=== 2) 调用注册的 native ===')
    for r in emu.reg_natives:
        fn = r['addr']
        print('  --- 0x%x ---' % fn)
        for envname, envval in (('env', emu.env_ptr), ('env0', 0)):
            before = len(emu.jni_log)
            st, err, ret = emu.call(fn, [envval, 0, 0, 0], timeout=40)
            print('    %s 状态=%s 返回=0x%x %s' % (envname, st, ret, err or ''))
            new = emu.jni_log[before:]
            print('      JNI %d 次: %s' % (len(new), [x.get('jni') for x in new[:25]]))
            for x in new[:12]:
                print('        ', x)
            if st == 'OK' and ret:
                try:
                    head = bytes(emu.uc.mem_read(ret, 64))
                    print('    [ret 头]', head[:32].hex())
                except Exception as e:
                    print('    [ret 不可读]', e)
            emu.scan_dex('after 0x%x/%s' % (fn, envname))

    # 2.5) 用 InputStream 形态调用（真实签名 getLoader(Object, InputStream)）
    print()
    print('=== 2.5) InputStream 形态 ===')
    try:
        amns_is = emu.make_inputstream(open('aowunnn.amns','rb').read())
        ctx = emu.new_obj('context', name='android.app.Application')
        print('  context @0x%x, InputStream @0x%x, %d 字节' % (ctx.addr, amns_is.addr, len(amns_is.data)))
        for r in emu.reg_natives:
            before = len(emu.jni_log)
            st, err, ret = emu.call(r['addr'], [emu.env_ptr, ctx.addr, amns_is.addr, 0], timeout=60)
            new = emu.jni_log[before:]
            print('  0x%x 状态=%s 返回=0x%x JNI=%d %s' % (r['addr'], st, ret, len(new), err or ''))
            print('     JNI:', [x.get('jni') for x in new[:20]])
            for x in new[:10]: print('       ', x)
            emu.scan_dex('IS 0x%x' % r['addr'])
            amns_is.pos = 0
    except Exception as e:
        print('  InputStream 阶段异常:', e)

    # 3) 用真实 amns 当 byte[] 再调一遍
    print()
    print('=== 3) 传 amns 字节数组调用 ===')
    try:
        amns = open('aowunnn.amns','rb').read()
        print('  amns 大小:', len(amns))
        o = emu.new_obj('bytearray', size=len(amns), data=bytearray(amns))
        print('  数组对象 @0x%x' % o.addr)
        for r in emu.reg_natives:
            before = len(emu.jni_log)
            st, err, ret = emu.call(r['addr'], [emu.env_ptr, o.addr, o.addr, len(amns)], timeout=60)
            new = emu.jni_log[before:]
            print('  0x%x 状态=%s 返回=0x%x JNI=%d %s' % (r['addr'], st, ret, len(new), err or ''))
            print('     JNI:', [x.get('jni') for x in new[:20]])
            for x in new[:10]: print('       ', x)
            if ret:
                try:
                    print('     ret头:', bytes(emu.uc.mem_read(ret,48)).hex())
                except Exception as e:
                    print('     ret不可读(0x%x) x1=0x%x x2=0x%x' % (
                        ret, emu.uc.reg_read(UC_ARM64_REG_X1), emu.uc.reg_read(UC_ARM64_REG_X2)))
            emu.scan_dex('amns 0x%x' % r['addr'])
            # 再试 (env, arr, arr, len) 之外的形态：x2=数组，x1=长度
            st2, err2, ret2 = emu.call(r['addr'], [emu.env_ptr, len(amns), o.addr, 0], timeout=60)
            print('    [变体 x1=len] 状态=%s 返回=0x%x %s' % (st2, ret2, err2 or ''))
            emu.scan_dex('变体 0x%x' % r['addr'])
    except Exception as e:
        print('  amns 阶段异常:', e)

    json.dump({'jni_log':emu.jni_log,'reg_natives':emu.reg_natives},
              open(OUT_LOG,'w'), ensure_ascii=False, indent=1)
    print()
    print('已保存', OUT_LOG)

if __name__ == '__main__':
    main()
