#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define BUFFERSIZE 1024
#define PORT 6789

#define max(a,b) (((a) > (b)) ? (a) : (b))
#define min(a,b) (((a) < (b)) ? (a) : (b))

int main(){
    int server_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (server_socket < 0){
        perror("FAILURE: Socket creation failed\n");
        return 1;
    }

    struct sockaddr_in server_address = {0};
    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(PORT);
    server_address.sin_addr.s_addr = INADDR_ANY; // 0.0.0.0, use DHCP to discover

    if (bind(server_socket, (struct sockaddr *) &server_address, sizeof(server_address)) < 0){
        perror("FAILURE: Binding the socket failed\n");
        close(server_socket);
        return 1;
    }

    if (listen(server_socket, 5) < 0){
        perror("FAILURE: Socket listening failed\n");
        close(server_socket);
        return 1;
    }

    while (1){
        printf("Waiting for client ...\n");

        struct sockaddr_in client_address = {0};
        socklen_t client_address_length = sizeof(client_address);
        int client_socket = accept(server_socket, (struct sockaddr *) &client_address, &client_address_length);
        if (client_socket < 0){
            perror("FAILURE: No client socket\n");
            close(server_socket);
            return 1;
        }

        char from_client_buffer[BUFFERSIZE];
        ssize_t from_client_length = recv(client_socket, from_client_buffer, BUFFERSIZE, 0);
        if (from_client_length < 0){
            perror("FAILURE: Receive failed from client\n");
            close(client_socket);
            continue;
        }
        
        char to_client_buffer[BUFFERSIZE];
        char response_head[] = "Server response echo: ";
        size_t response_head_length = sizeof(response_head);

        memcpy(to_client_buffer, response_head, response_head_length);
        memcpy(to_client_buffer + response_head_length - 1, from_client_buffer, min(from_client_length, BUFFERSIZE - response_head_length));

        if (send(client_socket, to_client_buffer, min(response_head_length + from_client_length, BUFFERSIZE), 0)){
            perror("FAILURE: Send failed\n");
        }
        close(client_socket);
    }
    close(server_socket);
    return 0;
}