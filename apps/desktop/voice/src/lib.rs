//! Voice isolation for calls: takes 10 ms of 48 kHz mono microphone audio at
//! a time and returns it with the background taken out.
//!
//! Two engines, for different hardware:
//! - light: RNNoise (nnnoiseless). A small recurrent net, well under 1 % of
//!   a core. Removes steady and most non-steady noise.
//! - strong: DeepFilterNet 3. A larger net that also removes clatter, dogs,
//!   music and the like, closest to commercial voice isolation. A few
//!   percent of a modern core; old machines may not keep up.
//!
//! Built as a plain WebAssembly module with a C-style interface (no
//! wasm-bindgen glue), because it runs inside an AudioWorklet, which has no
//! fetch, no TextDecoder and no ES module loader for glue code. The page
//! compiles the module and hands it to the worklet; the worklet writes
//! samples into `vx_input`, calls `vx_process`, and reads `vx_output`.

#[cfg(feature = "strong")]
use df::tract::{DfParams, DfTract, RuntimeParams};
#[cfg(feature = "strong")]
use ndarray::{ArrayView2, ArrayViewMut2};
use nnnoiseless::DenoiseState;

// No randomness in an AudioWorklet, and the model has no random operators.
#[cfg(all(feature = "strong", target_arch = "wasm32"))]
fn no_randomness(_: &mut [u8]) -> Result<(), getrandom::Error> {
	Err(getrandom::Error::UNSUPPORTED)
}
#[cfg(all(feature = "strong", target_arch = "wasm32"))]
getrandom::register_custom_getrandom!(no_randomness);

/// Samples per frame: 10 ms at 48 kHz, for both engines.
pub const FRAME: usize = 480;

enum Net {
	Light(Box<DenoiseState<'static>>),
	#[cfg(feature = "strong")]
	Strong(Box<DfTract>),
}

pub struct Engine {
	net: Net,
	input: [f32; FRAME],
	output: [f32; FRAME],
	scratch: [f32; FRAME],
	/// How much of the input is mixed back in (light engine), 0 for none:
	/// the most the background is turned down by.
	floor: f32,
	/// RNNoise's first frame is a fade-in, not audio.
	warm: bool,
}

fn floor_for(db: f32) -> f32 {
	if db >= 100. { 0. } else { 10f32.powf(-db.max(0.) / 20.) }
}

impl Engine {
	pub fn light() -> Self {
		Self::with(Net::Light(DenoiseState::new()))
	}

	#[cfg(feature = "strong")]
	/// `model`: DeepFilterNet's model archive (a .tar.gz of ONNX files).
	pub fn strong(model: &[u8]) -> Option<Self> {
		let params = DfParams::from_bytes(model).ok()?;
		let df = DfTract::new(params, &RuntimeParams::default_with_ch(1)).ok()?;
		if df.sr != 48_000 || df.hop_size != FRAME {
			return None;
		}
		Some(Self::with(Net::Strong(Box::new(df))))
	}

	fn with(net: Net) -> Self {
		Self { net, input: [0.; FRAME], output: [0.; FRAME], scratch: [0.; FRAME], floor: 0., warm: false }
	}

	/// The most the background is turned down, in dB; 100 or more for no limit.
	pub fn set_reduction(&mut self, db: f32) {
		match &mut self.net {
			Net::Light(_) => self.floor = floor_for(db),
			#[cfg(feature = "strong")]
			Net::Strong(df) => df.set_atten_lim(db),
		}
	}

	/// Clean `input` into `output`. Returns the light engine's estimate that
	/// the frame is speech (0..1), or the strong engine's local SNR in dB.
	pub fn process(&mut self) -> f32 {
		match &mut self.net {
			Net::Light(st) => {
				// RNNoise works on 16-bit sample values.
				for (s, x) in self.scratch.iter_mut().zip(&self.input) {
					*s = x * 32768.;
				}
				let vad = st.process_frame(&mut self.output, &self.scratch);
				let k = 1. / 32768.;
				for (o, x) in self.output.iter_mut().zip(&self.input) {
					*o = *o * k + x * self.floor;
				}
				if !self.warm {
					self.warm = true;
					self.output.fill(0.);
				}
				vad
			}
			#[cfg(feature = "strong")]
			Net::Strong(df) => {
				let inp = ArrayView2::from_shape((1, FRAME), &self.input[..]).expect("frame shape");
				let out = ArrayViewMut2::from_shape((1, FRAME), &mut self.output[..]).expect("frame shape");
				match df.process(inp, out) {
					Ok(lsnr) => lsnr,
					Err(_) => {
						self.output.copy_from_slice(&self.input);
						0.
					}
				}
			}
		}
	}
}

// The module's interface. Pointers are offsets into the module's memory.

/// Room for `len` bytes, to copy a model archive into before `vx_new_strong`.
#[unsafe(no_mangle)]
pub extern "C" fn vx_alloc(len: usize) -> *mut u8 {
	let mut v = Vec::<u8>::with_capacity(len);
	let p = v.as_mut_ptr();
	std::mem::forget(v);
	p
}

/// # Safety
/// `p` and `len` from one `vx_alloc` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_dealloc(p: *mut u8, len: usize) {
	drop(unsafe { Vec::from_raw_parts(p, 0, len) });
}

#[unsafe(no_mangle)]
pub extern "C" fn vx_new_light() -> *mut Engine {
	Box::into_raw(Box::new(Engine::light()))
}

/// Null when the model can't be loaded, or this build has no strong engine.
///
/// # Safety
/// `p` points at `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_new_strong(p: *const u8, len: usize) -> *mut Engine {
	#[cfg(feature = "strong")]
	{
		let model = unsafe { std::slice::from_raw_parts(p, len) };
		Engine::strong(model).map_or(std::ptr::null_mut(), |e| Box::into_raw(Box::new(e)))
	}
	#[cfg(not(feature = "strong"))]
	{
		let _ = (p, len);
		std::ptr::null_mut()
	}
}

/// # Safety
/// `e` from `vx_new_*`, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_input(e: *mut Engine) -> *mut f32 {
	unsafe { (*e).input.as_mut_ptr() }
}

/// # Safety
/// `e` from `vx_new_*`, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_output(e: *mut Engine) -> *const f32 {
	unsafe { (*e).output.as_ptr() }
}

#[unsafe(no_mangle)]
pub extern "C" fn vx_frame() -> usize {
	FRAME
}

/// # Safety
/// `e` from `vx_new_*`, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_process(e: *mut Engine) -> f32 {
	unsafe { (*e).process() }
}

/// # Safety
/// `e` from `vx_new_*`, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_set_reduction(e: *mut Engine, db: f32) {
	unsafe { (*e).set_reduction(db) }
}

/// # Safety
/// `e` from `vx_new_*`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vx_free(e: *mut Engine) {
	drop(unsafe { Box::from_raw(e) });
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Noise alone comes out much quieter.
	fn quieter_in_silence(mut e: Engine, at_most: f32) {
		let mut seed = 1u32;
		let mut noise = || {
			seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
			(seed >> 8) as f32 / (1u32 << 24) as f32 - 0.5
		};
		let (mut inp, mut out) = (0f32, 0f32);
		for f in 0..300 {
			for i in 0..FRAME {
				e.input[i] = 0.05 * noise();
			}
			e.process();
			if f >= 100 {
				inp += e.input.iter().map(|x| x * x).sum::<f32>();
				out += e.output.iter().map(|x| x * x).sum::<f32>();
			}
		}
		assert!(out < inp * at_most, "noise energy {out} of {inp}");
	}

	#[test]
	fn light_removes_noise() {
		// RNNoise is gentler with broadband hiss than with real-world noise.
		quieter_in_silence(Engine::light(), 0.25);
	}

	#[cfg(feature = "strong")]
	#[test]
	fn strong_removes_noise() {
		let Ok(model) = std::fs::read(env!("CARGO_MANIFEST_DIR").to_owned() + "/../static/voice/deepfilternet3.bin") else {
			eprintln!("model not built: run scripts/build-voice.mjs");
			return;
		};
		quieter_in_silence(Engine::strong(&model).expect("model loads"), 0.1);
	}
}
