from core.performance_analyzer import run_benchmark


def test_benchmark_small_sizes():
    # use small sizes for quick test
    results = run_benchmark(sizes=[("1 KB", 1024), ("10 KB", 10*1024)])
    assert len(results) == 4  # 2 algos * 2 sizes
    algos = {r.algorithm for r in results}
    assert algos == {"AES", "DES"}
    for r in results:
        assert r.encrypt_ms >= 0
        assert r.decrypt_ms >= 0
        assert r.encrypted_size > 0
