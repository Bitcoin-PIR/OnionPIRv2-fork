#include "query_queue.h"
#include "server.h"
#include "rlwe.h"
#include "wire.h"

#include <cstring>
#include <sstream>
#include <stdexcept>
#include <utility>

QueryQueue::QueryQueue(PirServer &server) : server_(server) {
    worker_ = std::thread(&QueryQueue::run, this);
}

QueryQueue::~QueryQueue() {
    stop();
}

std::uint64_t QueryQueue::submit(std::size_t client_id,
                                  const std::uint8_t *query,
                                  std::size_t query_len) {
    if (stopped_.load()) return 0;
    const std::uint64_t ticket = next_ticket_.fetch_add(1);
    Job job{ticket, client_id, std::vector<std::uint8_t>(query, query + query_len)};
    {
        std::lock_guard<std::mutex> lk(mu_);
        pending_.push_back(std::move(job));
        results_[ticket].status = QueryStatus::Queued;
    }
    cv_.notify_one();
    return ticket;
}

QueryStatus QueryQueue::status(std::uint64_t ticket) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = results_.find(ticket);
    if (it == results_.end()) return QueryStatus::NotFound;
    return it->second.status;
}

bool QueryQueue::result(std::uint64_t ticket,
                        std::vector<std::uint8_t> &out_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = results_.find(ticket);
    if (it == results_.end()) return false;
    if (it->second.status != QueryStatus::Done
            && it->second.status != QueryStatus::Error) {
        return false;
    }
    out_bytes = std::move(it->second.bytes);
    results_.erase(it);
    return true;
}

void QueryQueue::stop() {
    bool expected = false;
    if (!stopped_.compare_exchange_strong(expected, true)) {
        // Another caller already stopped us — just wait for the worker.
        if (worker_.joinable()) worker_.join();
        return;
    }
    cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

void QueryQueue::run() {
    for (;;) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [&] { return stopped_.load() || !pending_.empty(); });
            if (stopped_.load() && pending_.empty()) return;
            job = std::move(pending_.front());
            pending_.pop_front();
            processing_ticket_ = job.ticket;
            results_[job.ticket].status = QueryStatus::Processing;
        }

        // Process outside the lock so the worker doesn't block submit/status
        // callers for the duration of a query (~50 ms each).
        std::vector<std::uint8_t> response_bytes;
        std::string                error_msg;
        try {
            // The wire format of the synchronous answer_query path.
            RlweCt query = wire::deserialize_query(server_.get_pir_params(),
                                                   job.query_bytes.data(),
                                                   job.query_bytes.size());
            RlweCt response = server_.make_query(job.client_id, query);
            std::stringstream ss;
            server_.save_resp_to_stream(response, ss);
            const std::string s = ss.str();
            response_bytes.assign(s.begin(), s.end());
        } catch (const std::exception &e) {
            error_msg = e.what();
        } catch (...) {
            error_msg = "unknown error";
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            auto &entry = results_[job.ticket];
            if (error_msg.empty()) {
                entry.status = QueryStatus::Done;
                entry.bytes  = std::move(response_bytes);
            } else {
                entry.status = QueryStatus::Error;
                entry.bytes.assign(error_msg.begin(), error_msg.end());
            }
            processing_ticket_ = 0;
        }
        // No notify needed for status polling; callers spin or sleep.
    }
}
