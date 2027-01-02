//! Synthetic Android `JavaVM` (`JNIInvokeInterface`) and `JNIEnv` (`JNINativeInterface`)
//! runtime for OS-less emulation of native `.so` JNI functions and `JNI_OnLoad` inside
//! Kire's [`super::emulate::Machine`].
//!
//! Works across all Android ABIs supported by `Machine` (`aarch64`, `armv7`/Thumb,
//! `x86_64`, `x86`) by populating guest-memory function-pointer tables with `Machine`
//! thunks (`jni_vm::*` and `jni_env::*`) at the exact JNI specification vtable indices.

use std::collections::HashMap;

/// Synthetic Java object / array / class handle managed by [`JniState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JniObj {
    Class(String),
    String(String),
    ByteArray(Vec<u8>),
    IntArray(Vec<i32>),
    DirectBuffer { addr: u64, capacity: u64 },
    Object(String),
}

/// A native method binding captured from `(*env)->RegisterNatives(env, cls, methods, n)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JniRegisteredNative {
    pub class_name: String,
    pub name: String,
    pub signature: String,
    pub fn_va: u64,
}

/// Per-`Machine` synthetic JNI runtime state.
#[derive(Clone, Debug)]
pub struct JniState {
    /// Guest address of `JavaVM*` (points to the 8-slot `JNIInvokeInterface` table).
    pub vm_ptr: u64,
    /// Guest address of `JNIEnv*` (points to the 233-slot `JNINativeInterface` table).
    pub env_ptr: u64,
    /// Next synthetic object handle (`0x7000_0001..`).
    next_handle: u64,
    /// Synthetic Java object / class / array store.
    pub objects: HashMap<u64, JniObj>,
    /// Class-name -> cached `jclass` handle.
    class_handles: HashMap<String, u64>,
    /// Synthetic `jmethodID` / `jfieldID` metadata (`id -> (class, name, sig)`).
    pub members: HashMap<u64, (String, String, String)>,
    /// Active pinned array buffers from `Get*ArrayElements` / `GetPrimitiveArrayCritical`:
    /// `(handle, guest_ptr) -> element_count`.
    pub pinned_arrays: HashMap<(u64, u64), usize>,
    /// Dynamic bindings captured via `(*env)->RegisterNatives(...)`.
    pub registered_natives: Vec<JniRegisteredNative>,
    /// Last Java exception thrown via `ThrowNew`, if any (`(class, message)`).
    pub exception: Option<(String, String)>,
}

impl JniState {
    pub fn new(vm_ptr: u64, env_ptr: u64) -> Self {
        Self {
            vm_ptr,
            env_ptr,
            next_handle: 0x7000_0001,
            objects: HashMap::new(),
            class_handles: HashMap::new(),
            members: HashMap::new(),
            pinned_arrays: HashMap::new(),
            registered_natives: Vec::new(),
            exception: None,
        }
    }

    pub fn alloc_obj(&mut self, obj: JniObj) -> u64 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        self.objects.insert(h, obj);
        h
    }

    pub fn intern_class(&mut self, name: &str) -> u64 {
        if let Some(&h) = self.class_handles.get(name) {
            return h;
        }
        let h = self.alloc_obj(JniObj::Class(name.to_string()));
        self.class_handles.insert(name.to_string(), h);
        h
    }

    pub fn intern_member(&mut self, cls: String, name: String, sig: String) -> u64 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        self.members.insert(h, (cls, name, sig));
        h
    }

    pub fn class_name(&self, handle: u64) -> String {
        match self.objects.get(&handle) {
            Some(JniObj::Class(c)) | Some(JniObj::Object(c)) => c.clone(),
            Some(JniObj::String(_)) => "java/lang/String".to_string(),
            Some(JniObj::ByteArray(_)) => "[B".to_string(),
            Some(JniObj::IntArray(_)) => "[I".to_string(),
            Some(JniObj::DirectBuffer { .. }) => "java/nio/DirectByteBuffer".to_string(),
            None => format!("jclass_0x{handle:x}"),
        }
    }
}

/// Number of pointer slots in `JNIInvokeInterface` (`JavaVM`).
pub const JNI_VM_SLOT_COUNT: usize = 8;

/// Number of pointer slots in `JNINativeInterface` (`JNIEnv`, JNI 1.6+).
pub const JNI_ENV_SLOT_COUNT: usize = 233;

/// Standard `JNIInvokeInterface` (`JavaVM`) vtable entries: `(slot_index, thunk_name)`.
pub const JNI_VM_SLOTS: &[(usize, &str)] = &[
    (3, "jni_vm::DestroyJavaVM"),
    (4, "jni_vm::AttachCurrentThread"),
    (5, "jni_vm::DetachCurrentThread"),
    (6, "jni_vm::GetEnv"),
    (7, "jni_vm::AttachCurrentThreadAsDaemon"),
];

/// Standard `JNINativeInterface` (`JNIEnv`) vtable entries: `(slot_index, thunk_name)`.
pub const JNI_ENV_SLOTS: &[(usize, &str)] = &[
    (4, "jni_env::GetVersion"),
    (6, "jni_env::FindClass"),
    (14, "jni_env::ThrowNew"),
    (15, "jni_env::ExceptionOccurred"),
    (16, "jni_env::ExceptionDescribe"),
    (17, "jni_env::ExceptionClear"),
    (21, "jni_env::NewGlobalRef"),
    (22, "jni_env::DeleteGlobalRef"),
    (23, "jni_env::DeleteLocalRef"),
    (25, "jni_env::NewLocalRef"),
    (31, "jni_env::GetObjectClass"),
    (33, "jni_env::GetMethodID"),
    (94, "jni_env::GetFieldID"),
    (113, "jni_env::GetStaticMethodID"),
    (144, "jni_env::GetStaticFieldID"),
    (163, "jni_env::NewString"),
    (164, "jni_env::GetStringLength"),
    (167, "jni_env::NewStringUTF"),
    (168, "jni_env::GetStringUTFLength"),
    (169, "jni_env::GetStringUTFChars"),
    (170, "jni_env::ReleaseStringUTFChars"),
    (171, "jni_env::GetArrayLength"),
    (176, "jni_env::NewByteArray"),
    (180, "jni_env::NewIntArray"),
    (184, "jni_env::GetByteArrayElements"),
    (188, "jni_env::GetIntArrayElements"),
    (192, "jni_env::ReleaseByteArrayElements"),
    (196, "jni_env::ReleaseIntArrayElements"),
    (200, "jni_env::GetByteArrayRegion"),
    (204, "jni_env::GetIntArrayRegion"),
    (208, "jni_env::SetByteArrayRegion"),
    (212, "jni_env::SetIntArrayRegion"),
    (215, "jni_env::RegisterNatives"),
    (216, "jni_env::UnregisterNatives"),
    (222, "jni_env::GetPrimitiveArrayCritical"),
    (223, "jni_env::ReleasePrimitiveArrayCritical"),
    (228, "jni_env::ExceptionCheck"),
    (229, "jni_env::NewDirectByteBuffer"),
    (230, "jni_env::GetDirectBufferAddress"),
    (231, "jni_env::GetDirectBufferCapacity"),
];

/// Match a `jni_vm::*` or `jni_env::*` thunk name to its static string slice.
pub fn jni_stub_name(name: &str) -> Option<&'static str> {
    if name.starts_with("jni_vm::") {
        return JNI_VM_SLOTS
            .iter()
            .find_map(|&(_, s)| (s == name).then_some(s));
    }
    if name.starts_with("jni_env::") {
        return JNI_ENV_SLOTS
            .iter()
            .find_map(|&(_, s)| (s == name).then_some(s));
    }
    None
}
