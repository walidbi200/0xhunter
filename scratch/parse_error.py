from bs4 import BeautifulSoup

html = open('/home/huan/claude-bug-bounty/scratch/search_error.html').read()
soup = BeautifulSoup(html, 'html.parser')
main_content = soup.find('main')
if main_content:
    print(main_content.get_text(separator=' ', strip=True)[:1000])
else:
    print('No main content found')
