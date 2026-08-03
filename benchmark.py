import time
from collections import deque
import statistics

# Current implementation
def check_rate_limit_list(user_id: str, rate_limit_store):
    now = time.time()
    if user_id not in rate_limit_store:
        rate_limit_store[user_id] = []

    # Remove old requests (window: 1 minute)
    rate_limit_store[user_id] = [t for t in rate_limit_store[user_id] if now - t < 60]

    if len(rate_limit_store[user_id]) > 30: # Max 30 requests per minute
        pass

    rate_limit_store[user_id].append(now)

# Optimized implementation using deque
def check_rate_limit_deque(user_id: str, rate_limit_store):
    now = time.time()
    if user_id not in rate_limit_store:
        rate_limit_store[user_id] = deque()

    user_deque = rate_limit_store[user_id]

    # Remove old requests (window: 1 minute)
    while user_deque and now - user_deque[0] >= 60:
        user_deque.popleft()

    if len(user_deque) > 30: # Max 30 requests per minute
        pass

    user_deque.append(now)


def run_benchmark(func, store_type, iterations=100000, user_count=100):
    store = {}
    if store_type == "list":
        for i in range(user_count):
            store[f"user_{i}"] = [time.time() - 30 for _ in range(15)]
    else:
        for i in range(user_count):
            store[f"user_{i}"] = deque([time.time() - 30 for _ in range(15)])

    times = []

    start_time = time.time()
    for i in range(iterations):
        func(f"user_{i % user_count}", store)
    end_time = time.time()

    return end_time - start_time

print("Running benchmark...")
# Run multiple times and take the average
list_times = []
deque_times = []

for _ in range(5):
    list_times.append(run_benchmark(check_rate_limit_list, "list"))
    deque_times.append(run_benchmark(check_rate_limit_deque, "deque"))

list_avg = statistics.mean(list_times)
deque_avg = statistics.mean(deque_times)

print(f"List implementation average time: {list_avg:.4f} seconds")
print(f"Deque implementation average time: {deque_avg:.4f} seconds")
print(f"Improvement: {(list_avg - deque_avg) / list_avg * 100:.2f}% faster")
