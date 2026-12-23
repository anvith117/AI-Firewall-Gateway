// Fixed number of persistent HTTP/1.1 clients. Output is written after timing.
#include <curl/curl.h>
#include <atomic>
#include <barrier>
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
using namespace std;
using Clock=chrono::steady_clock;
long long ns(Clock::time_point a, Clock::time_point b){
    return chrono::duration_cast<chrono::nanoseconds>(b-a).count();
}
struct Sample{string data;long http=0;long long latency=0, start=0;int error=0;};
size_t save(char* ptr,size_t sz,size_t n,void* dst){
    static_cast<string*>(dst)->append(ptr,sz*n);return sz*n;
}
int main(int argc,char** argv){
    if(argc!=5)return 1;
    const int clients=stoi(argv[1]);
    string url=argv[2];ifstream f(argv[3]);string line;
    vector<string> bodies;while(getline(f,line))bodies.push_back(line);
    if(bodies.empty())return 2;
    vector<Sample> samples(bodies.size());
    curl_global_init(CURL_GLOBAL_DEFAULT);
    atomic<size_t> index=0;
    Clock::time_point start,finish;
    barrier ready(clients,[&]() noexcept {start=Clock::now();});
    barrier done(clients,[&]() noexcept {finish=Clock::now();});
    vector<thread> workers;
    for(int worker=0;worker<clients;worker++)workers.emplace_back([&,worker](){
        auto c=curl_easy_init();
        auto headers=curl_slist_append(nullptr,"Content-Type: application/json");
        headers=curl_slist_append(headers,"Expect:");
        curl_easy_setopt(c,CURLOPT_HTTPHEADER,headers);
        curl_easy_setopt(c,CURLOPT_URL,url.c_str());
        curl_easy_setopt(c,CURLOPT_PROXY,"");
        curl_easy_setopt(c,CURLOPT_TIMEOUT,60L);
        curl_easy_setopt(c,CURLOPT_NOSIGNAL,1L);
        curl_easy_setopt(c,CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1);
        curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,save);
        auto post=[&](Sample& sample,const string& body){
            curl_easy_setopt(c,CURLOPT_POSTFIELDS,body.c_str());
            curl_easy_setopt(c,CURLOPT_WRITEDATA,&sample.data);
            auto t=Clock::now();
            sample.error=curl_easy_perform(c);
            sample.latency=ns(t,Clock::now());
            curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&sample.http);
            return t;
        };
        Sample warm;
        post(warm,bodies[worker%bodies.size()]);
        ready.arrive_and_wait();
        for(;;){
            auto i=index.fetch_add(1);
            if(i>=bodies.size())break;
            auto t=post(samples[i],bodies[i]);
            samples[i].start=ns(start,t);
        }
        done.arrive_and_wait();
        curl_easy_cleanup(c);curl_slist_free_all(headers);
    });
    for(auto& t:workers)t.join();
    ofstream output(argv[4],ios::binary);
    for(auto& s:samples){
        output<<s.start<<" "<<s.latency<<" "<<s.error<<" "<<s.http<<" "<<s.data.size()<<"\n";
        output.write(s.data.data(),s.data.size());
    }
    cout<<ns(start,finish)<<"\n";curl_global_cleanup();
}
