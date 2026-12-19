# Official Apache httpd image, pinned by digest so a re-pushed tag cannot change what runs.
FROM httpd:2.4.72-alpine@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34

RUN sed -i \
      -e 's|^#\(LoadModule proxy_module modules/mod_proxy.so\)|\1|' \
      -e 's|^#\(LoadModule proxy_http_module modules/mod_proxy_http.so\)|\1|' \
      /usr/local/apache2/conf/httpd.conf \
  && printf '\nInclude conf/extra/ports.conf\nInclude conf/extra/proxy.conf\n' >> /usr/local/apache2/conf/httpd.conf

COPY ports.conf proxy.conf /usr/local/apache2/conf/extra/
