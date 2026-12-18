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

int main(){
    int client_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (client_socket < 0){
        perror("FAILURE: Cannot connect to socket!\n");
        return 1;
    }

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(PORT);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int connection_status = connect(client_socket, (struct sockaddr *) &address, sizeof(address));
    if (connection_status < 0){
        perror("There was an error making a connection to the server\n"); 
        return 1;
    }

    char user_buffer[BUFFERSIZE] = {0};
    char server_buffer[BUFFERSIZE];

    printf("> ");
    if (fgets(user_buffer, BUFFERSIZE, stdin) == NULL){
        perror("Problem for receiving user input");
        close(client_socket);
        return 1;
    }

    size_t length = strlen(user_buffer);
    if (length > 0 && user_buffer[length - 1] == '\n') {
        length--;
        user_buffer[length] = '\0';
    }

    printf("What I wrote: %s (length: %ld)\n", user_buffer, length);
    if (send(client_socket, user_buffer, length, 0) < 0) {
        perror("Send failed");
        close(client_socket);
        return 1;
    }

    ssize_t receive_length = recv(client_socket, server_buffer, BUFFERSIZE, 0);
    if (receive_length >= 0){
        server_buffer[receive_length - 1] = '\0';
        printf("FROM SERVER: %s (%ld bytes transmitted)\n", server_buffer, receive_length);
    }
    else{
        printf("PROBLEM: Receive nothing from server\n");
    }
    close(client_socket);


}