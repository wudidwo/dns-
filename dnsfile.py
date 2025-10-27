import asyncio
import aiodns
import random
import optparse

async def query(resolver,host,type):
    try:
        return await resolver.query(host, type)
    except Exception as e:
        pass

async def detect_host(main_domain,num=5):
    resolver = aiodns.DNSResolver(timeout=5)
    task = []
    for i in range(num):
        sub_domain = "".join(random.sample("abcdefghijklmnopqrstuvwxyz",random.randint(8,12)))
        domain = sub_domain+"."+ main_domain
        task.append(query(resolver,domain,'A'))

    results = await asyncio.gather(*task)#gather用于并发执行多个异步任务

    blacklist_ips = set()
    for result in results:
        for it in result:
            blacklist_ips.add(str(it.host))

    return results, list(blacklist_ips)

async def detect_cname(sub_domain):
    resolver = aiodns.DNSResolver(timeout=5)
    result = await query(resolver,sub_domain,'CNAME')
    return result

async def main():
    parser = optparse.OptionParser("%prog " + "[options] [domain]")
    parser.add_option('-a', action="store", dest='main_domain', type='string', help='主域名，用于泛解析检测')
    parser.add_option('-c', action="store", dest='sub_domain', type='string', help='子域名，用于 CNAME 查询')
    (options, args) = parser.parse_args()

    main_domain = options.main_domain
    sub_domain = options.sub_domain

    if main_domain:
        results, blacklist_ips = await detect_host(main_domain)
        print("查询结果（每个随机子域名一行）：")
        print(str(results).replace("],", "],\n"))
        if blacklist_ips:
            print(f"\n检测到泛解析，黑名单 IP: {blacklist_ips}")
        else:
            print("\n未检测到泛解析（随机子域名无响应）")
    elif sub_domain:
        result = await detect_cname(sub_domain)
        print("CNAME 查询结果：")
        print(str(result).replace("<", "\n<"))
    else:
        print("用法: python wildcard_detector.py -a example.com 或 -c sub.example.com")


if __name__ == '__main__':
    asyncio.run(main())
