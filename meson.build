project('tic-benchmarks', 'c', default_options: ['optimization=2', 'warning_level=1'])

if host_machine.system() != 'linux' or host_machine.cpu_family() != 'x86_64'
  error('The paper benchmark uses the Linux x86-64 acceleration paths.')
endif

cc = meson.get_compiler('c')
config = configuration_data()
config.set10('SYMBOLS_HAVE_UNDERSCORE_PREFIX', cc.symbols_have_underscore_prefix())
config.set10('KERNELISH', false)
configure_file(output: 'cbconfig.h', configuration: config)

# Match the upstream optimization assumptions. Unused Google benchmark functions
# share translation units with the primitives, so discard their uncalled sections.
add_project_arguments('-Wno-pointer-sign', '-fno-strict-aliasing', '-fwrapv',
                      '-ffunction-sections', '-fdata-sections', language: 'c')
add_project_link_arguments('-Wl,--gc-sections', language: 'c')

bhctr = executable('bhctr-bench',
  'tic/paper_cli.c',
  'tic/bhctr/bhctr.c',
  'hctr2/benchmark/src/aes.c',
  'hctr2/benchmark/src/polyval.c',
  'hctr2/benchmark/src/xctr.c',
  'hctr2/benchmark/src/x86_64/polyval-clmulni_asm.S',
  'hctr2/test_vectors/converted/cstruct/hctr2_testvecs.c',
  'hctr2/third_party/linux-kernel/aes_ti.c',
  'hctr2/third_party/linux-kernel/gf128.c',
  'hctr2/third_party/linux-kernel/x86_64/aes_ctrby8_avx-x86_64.S',
  'hctr2/third_party/linux-kernel/x86_64/aesni-intel_asm.S',
  include_directories: include_directories(
    'tic', 'hctr2/benchmark/src', 'hctr2/test_vectors/converted/cstruct',
    'hctr2/third_party/linux-kernel'),
)

fhctr = executable('fhctr-bench',
  'tic/paper_cli.c',
  'tic/fhctr/fhctr.c',
  'adiantum/benchmark/src/aes.c',
  'adiantum/benchmark/src/chacha.c',
  'adiantum/benchmark/src/nh.c',
  'adiantum/benchmark/src/poly1305.c',
  'adiantum/benchmark/src/x86_64/nh-avx2-x86_64.S',
  'adiantum/benchmark/src/x86_64/nh-sse2-x86_64.S',
  'adiantum/third_party/linux-kernel/aes_ti.c',
  'adiantum/third_party/linux-kernel/x86_64/chacha-avx2-x86_64.S',
  'adiantum/third_party/linux-kernel/x86_64/chacha-avx512vl-x86_64.S',
  'adiantum/third_party/linux-kernel/x86_64/chacha-ssse3-x86_64.S',
  include_directories: include_directories(
    'tic', 'adiantum/benchmark/src', 'adiantum/benchmark/testvectors',
    'adiantum/third_party/linux-kernel'),
  c_args: ['-mssse3'],
)

test('bHCTR and HCTR2 correctness', bhctr, args: ['--selftest'])
test('fHCTR and Adiantum correctness', fhctr, args: ['--selftest'])
test('bHCTR rejects conflicting key-setup options', bhctr,
  args: ['--selftest', '--with-key-setup', '--without-key-setup'], should_fail: true)
test('fHCTR rejects conflicting key-setup options', fhctr,
  args: ['--selftest', '--without-key-setup', '--with-key-setup'], should_fail: true)

foreach suite : ['hctr2', 'adiantum']
  template_check = executable(suite + '-template-check', 'tests/test_timing_template.c',
    include_directories: include_directories(suite + '/benchmark/src'))
  test(suite + ' timing template', template_check)
endforeach
